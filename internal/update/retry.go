package update

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"time"
)

// Every download in this package goes through getWithRetry: the release lookup, checksums.txt, its signature bundle,
// the archive, and the daemon's self-update (which calls Check and Apply). A transient failure (a network error, a
// truncated body, or any status other than 200, 403 and 404) is retried, and each attempt is a new request, so a
// redirect to a fresh signed download URL is followed again. Limits and verification are unchanged.

// retryAttempts is the total number of tries, including the first.
const retryAttempts = 4

// retryDelays are the waits before the second, third and fourth try; each gets a random extra of up to retryJitter.
var (
	retryDelays = []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
	retryJitter = 250 * time.Millisecond
)

// statusError is a response that is not 200.
type statusError struct {
	Name   string
	Status int
}

func (e *statusError) Error() string {
	return fmt.Sprintf("下載 %s 失敗（HTTP %d）", e.Name, e.Status)
}

// retryable reports whether an attempt that failed with err should be tried again.
func retryable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.Status != http.StatusNotFound && se.Status != http.StatusForbidden
	}
	return !errors.Is(err, errTooLarge)
}

// errTooLarge means the body exceeded its limit. A larger body is not transient.
var errTooLarge = errors.New("larger than expected")

// backoff is the wait before attempt number n (2 = the second try).
func backoff(n int) time.Duration {
	i := min(n-2, len(retryDelays)-1)
	return retryDelays[i] + time.Duration(rand.Int64N(int64(retryJitter)+1)) //nolint:gosec // jitter spreads retries, it is not a secret
}

// getWithRetry fetches url with header, returns at most limit bytes, and retries transient failures. name is
// the file or resource, for messages.
func getWithRetry(ctx context.Context, client *http.Client, url, name string, header http.Header, limit int64) ([]byte, error) {
	var last error
	for attempt := 1; attempt <= retryAttempts; attempt++ {
		if attempt > 1 {
			timer := time.NewTimer(backoff(attempt))
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		data, err := getOnce(ctx, client, url, name, header, limit)
		if err == nil {
			return data, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !retryable(err) {
			return nil, unretryable(name, err)
		}
		last = err
	}
	return nil, &downloadError{Name: name, Attempts: retryAttempts, Reason: reasonOf(last)}
}

// getOnce is one attempt. It reports a retryable failure as an error that retryable accepts.
func getOnce(ctx context.Context, client *http.Client, url, name string, header http.Header, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, &statusError{Name: name, Status: res.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: %w", name, errTooLarge)
	}
	if res.ContentLength >= 0 && int64(len(data)) != res.ContentLength {
		return nil, fmt.Errorf("%s: body truncated: %w", name, io.ErrUnexpectedEOF)
	}
	return data, nil
}

// downloadError is the final failure after every attempt. Its message is zh-Hant and says what to do.
type downloadError struct {
	Name     string
	Attempts int
	Reason   string
}

func (e *downloadError) Error() string {
	return fmt.Sprintf("從 GitHub 下載 %s 失敗（%s，已嘗試 %d 次）。網路恢復後再執行 hsulab update；目前版本不受影響。", e.Name, e.Reason, e.Attempts)
}

// unretryable is the message for a failure that is not transient.
func unretryable(name string, err error) error {
	if errors.Is(err, errTooLarge) {
		return fmt.Errorf("%s 比預期大，已拒絕安裝", name)
	}
	return err
}

// reasonOf names the last failure in zh-Hant.
func reasonOf(err error) string {
	var se *statusError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("HTTP %d", se.Status)
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "下載中途被截斷"
	}
	return "網路連線失敗"
}
