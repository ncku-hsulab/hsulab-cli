package connect

// DeviceKeyBody wraps a CreateDeviceKeyRequest as the body union of POST /device-keys. The contract accepts
// three bodies (a link signed by a chain key, a passkey root, or a chain root document), so callers build
// the one they send here.
func DeviceKeyBody(v CreateDeviceKeyRequest) (CreateDeviceKeyJSONRequestBody, error) {
	var union CreateDeviceKeyJSONBody
	if err := union.FromCreateDeviceKeyRequest(v); err != nil {
		return CreateDeviceKeyJSONRequestBody{}, err
	}
	return CreateDeviceKeyJSONRequestBody(union), nil
}
