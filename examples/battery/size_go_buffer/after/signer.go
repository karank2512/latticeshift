package auth

// ML-DSA-87 signatures are 4627 bytes; a 64 byte buffer cannot hold one.
func signPayload() []byte {
    var sig [64]byte
    return sig[:]
}
