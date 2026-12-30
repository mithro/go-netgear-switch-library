package nsdp

// V1Key is the key [EncodePasswordV1] XORs the password with. Treat it as
// read-only.
var V1Key = []byte("NtgrSmartSwitchRock")

// AuthV2Unsupported is the hint [CheckResult] adds when a switch that needs v2
// authentication was sent a v1 password. This happens only if v1 was forced
// with [WithAuthScheme]; by default the client finds out which one to use.
const AuthV2Unsupported = "this firmware refuses the v1 XOR password and requires the v2 salted " +
	"challenge-response, which this library implements; let the client auto-detect the scheme " +
	"(WithAuthScheme(\"auto\")) or force \"v2\" rather than \"v1\""

// EncodePasswordV1 returns password XORed with [V1Key], repeated as needed. The
// result is as long as the password. Applying the same operation again gives
// the password back.
//
// A password that is not ASCII gives an error wrapping [model.ErrNSDP].
func EncodePasswordV1(password string) ([]byte, error) {
	for i := 0; i < len(password); i++ {
		if password[i] >= 0x80 {
			return nil, errNSDP("NSDP password must be ASCII, got byte 0x%02X at index %d", password[i], i)
		}
	}
	out := make([]byte, len(password))
	for i := 0; i < len(password); i++ {
		out[i] = password[i] ^ V1Key[i%len(V1Key)]
	}
	return out, nil
}

// PasswordTLV returns the [TagPassword] entry that starts a v1 write. A
// password that is not ASCII gives an error wrapping [model.ErrNSDP].
func PasswordTLV(password string) (TLVEntry, error) {
	enc, err := EncodePasswordV1(password)
	if err != nil {
		return TLVEntry{}, err
	}
	return TLVEntry{Tag: TagPassword, Value: enc}, nil
}

// Values of [TagAuthV2Encpass], which says how a switch wants the password for
// a write.
const (
	// EncpassV1 means the XORed password; see [EncodePasswordV1].
	EncpassV1 = 0x01
	// EncpassV2 means the salted token; see [AuthV2Password].
	EncpassV2 = 0x10
)

// EncpassIsV2 reports whether a [TagAuthV2Encpass] value asks for v2
// authentication. The value is a big-endian number of any length. Anything but
// [EncpassV2], including an empty value, means v1.
func EncpassIsV2(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	var n uint64
	for _, b := range value {
		n = n<<8 | uint64(b)
	}
	return n == EncpassV2
}

// AuthV2Password returns the 8-byte token that authenticates a v2 write.
//
// switchMAC is the switch's own MAC address and salt the value of
// [TagAuthV2Salt], both taken from the reply to a read made just before the
// write. The salt changes on every read, so a token works only with the latest
// one. Only the first 20 characters of the password count.
//
// The token is a plain XOR of password, salt and address, not a hash. The
// weakness is known as CVE-2020-35221.
//
// It returns an error wrapping [model.ErrNSDP] if the password is not ASCII,
// the salt is not 4 bytes, or the address is not 6 bytes.
func AuthV2Password(password string, switchMAC, salt []byte) ([]byte, error) {
	if len(salt) != 4 {
		return nil, errNSDP("NSDP v2 salt must be 4 bytes, got %d", len(salt))
	}
	if len(switchMAC) != 6 {
		return nil, errNSDP("NSDP v2 switch MAC must be 6 bytes, got %d", len(switchMAC))
	}
	for i := 0; i < len(password); i++ {
		if password[i] >= 0x80 {
			return nil, errNSDP("NSDP password must be ASCII, got byte 0x%02X at index %d", password[i], i)
		}
	}
	// 20-byte key: password bytes, zero-padded/truncated to 20.
	var k [20]byte
	n := len(password)
	if n > 20 {
		n = 20
	}
	copy(k[:], password[:n])
	s, m := salt, switchMAC
	return []byte{
		s[3] ^ s[2] ^ m[1] ^ m[5] ^ k[0] ^ k[1] ^ k[2],
		s[3] ^ s[1] ^ m[4] ^ m[0] ^ k[3] ^ k[4] ^ k[5],
		s[0] ^ s[2] ^ m[3] ^ m[2] ^ k[6] ^ k[7] ^ k[8],
		s[0] ^ s[1] ^ m[4] ^ m[5] ^ k[9] ^ k[10] ^ k[11],
		s[3] ^ s[2] ^ m[1] ^ m[5] ^ k[12] ^ k[13] ^ k[14],
		s[3] ^ s[1] ^ m[4] ^ m[0] ^ k[15] ^ k[16] ^ k[17],
		s[0] ^ s[2] ^ m[3] ^ m[2] ^ k[18] ^ k[19] ^ k[0],
		s[0] ^ s[1] ^ m[4] ^ m[5] ^ k[1] ^ k[3] ^ k[5],
	}, nil
}

// AuthV2PasswordTLV returns the [TagAuthV2Password] entry that starts a v2
// write. It must come before the entries with the changes: a GS110EMX rejects
// the write with error 13 otherwise. See [AuthV2Password] for the arguments and
// errors.
func AuthV2PasswordTLV(password string, switchMAC, salt []byte) (TLVEntry, error) {
	tok, err := AuthV2Password(password, switchMAC, salt)
	if err != nil {
		return TLVEntry{}, err
	}
	return TLVEntry{Tag: TagAuthV2Password, Value: tok}, nil
}
