// Package crypto keeps small byte-slice utilities shared by Kwantro cryptographic wrappers.
package crypto

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
