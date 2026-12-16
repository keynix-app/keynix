package vault

import (
	"encoding/json"
	"testing"
)

func FuzzVaultEnvelopeJSONAndOpen(f *testing.F) {
	f.Add([]byte(`{"version":2,"kdf":"argon2id","nonce":"AAAA","data":"BBBB"}`))
	f.Add([]byte(`{"version":99,"kdf":"none"}`))
	f.Add([]byte(`{`))

	dek := make([]byte, 32)
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64*1024 {
			return
		}
		var env vaultEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return
		}
		_ = envelopeAAD(env)
		_, _, _ = openVaultPayload(dek, env)
	})
}
