package machinecmd

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/mdp/qrterminal/v3"
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/policy"

	connectapi "github.com/ncku-hsulab/hsulab-cli/internal/api/connect"
	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// enrollLocal runs method A (`--code`) on this computer: the daemon must run, Connect shows the user code and
// words, and a signed-in device approves in the browser. It needs no Portal sign-in on this computer.
func enrollLocal(ctx contextT, f *cmdutil.Factory, name, kind, joinSecret string, yes bool) (enrollResult, error) {
	api, err := connectapi.NewClientWithResponses(connectapi.ServerURL(), connectapi.WithHTTPClient(f.HTTP()))
	if err != nil {
		return enrollResult{}, err
	}
	var id localapi.Identity
	if err := localapi.NewClient(localapi.Endpoint).Get(ctx, "identity", &id); err != nil {
		return enrollResult{}, &clierr.Error{Exit: clierr.ExitNotFound, Code: "daemon_not_running", Message: "hsulabd 沒有在這台電腦上執行: " + err.Error(), Hint: "請用 sudo hsulab machine add --code 安裝並加入"}
	}
	words, err := machineWords(id.Ed25519)
	if err != nil {
		return enrollResult{}, err
	}
	show := func(url, code string) error {
		fmt.Fprintf(f.IOStreams.ErrOut, "請在已登入的電腦打開這個連結，或掃描 QR code：\n%s\n裝置代碼: %s\n", url, code)
		fmt.Fprintf(f.IOStreams.ErrOut, "機器金鑰: %s\n機器六個字: %s\n核准前請先與核准頁面的六個字核對。\n", id.MachineKeyID, words)
		qrterminal.GenerateHalfBlock(url, qrterminal.L, f.IOStreams.ErrOut)
		return nil
	}
	// The daemon pins version 1 only after this local confirmation (PROTOCOL.md 12.1, S5 follow-ups).
	confirm := func(signerWords string) error {
		fmt.Fprintf(f.IOStreams.ErrOut, "簽署鏈的六個字: %s\n", signerWords)
		return cmdutil.Confirm(f.IOStreams, yes, "簽署鏈的六個字與核准頁面一致嗎？")
	}
	pin := func(ctx contextT, signers []policy.SignerChain, envelope json.RawMessage, machineProof []policy.Envelope) error {
		body, err := core.GenesisJSON(signers, envelope, machineProof)
		if err != nil {
			return err
		}
		var out map[string]uint64
		if err := localapi.NewClient(localapi.Endpoint).Post(ctx, "genesis", body, &out); err != nil {
			return &clierr.Error{Exit: clierr.ExitInvalid, Code: "genesis_rejected", Message: err.Error()}
		}
		return nil
	}
	return enrollDevice(ctx, api, id.Ed25519, id.X25519, name, kind, joinSecret, f.IOStreams.ErrOut, show, 3*time.Second, confirm, pin)
}
