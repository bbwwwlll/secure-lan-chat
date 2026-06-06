package protocol

import "testing"

func TestComputeAuthenticationCodeConsistency(t *testing.T) {
	clientUsername := "alice"
	serverUsername := "bob"
	clientIdentity := "clientPub"
	serverIdentity := "serverPub"
	clientEphemeral := "clientEph"
	serverEphemeral := "serverEph"

	code1 := ComputeAuthenticationCode(AuthenticationProtocolVersion, clientUsername, serverUsername, clientIdentity, serverIdentity, clientEphemeral, serverEphemeral)
	code2 := ComputeAuthenticationCode(AuthenticationProtocolVersion, clientUsername, serverUsername, clientIdentity, serverIdentity, clientEphemeral, serverEphemeral)

	if code1 != code2 {
		t.Fatalf("authentication codes do not match: %s vs %s", code1, code2)
	}

	if len(code1) != 14 {
		t.Fatalf("authentication code has unexpected length: %s", code1)
	}
}

func TestComputeAuthenticationCodeClientServerViewsMatch(t *testing.T) {
	clientUsername := "alice"
	serverUsername := "bob"
	clientIdentity := "aliceIdentityPub"
	serverIdentity := "bobIdentityPub"
	clientEphemeral := "aliceEphemeralPub"
	serverEphemeral := "bobEphemeralPub"

	clientView := ComputeAuthenticationCode(AuthenticationProtocolVersion, clientUsername, serverUsername, clientIdentity, serverIdentity, clientEphemeral, serverEphemeral)

	// The server must still place client fields first and server fields second.
	serverView := ComputeAuthenticationCode(AuthenticationProtocolVersion, clientUsername, serverUsername, clientIdentity, serverIdentity, clientEphemeral, serverEphemeral)

	if clientView != serverView {
		t.Fatalf("client/server authentication codes do not match: %s vs %s", clientView, serverView)
	}
}
