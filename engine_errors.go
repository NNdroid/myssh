package myssh

import "errors"

// errSocketProtectionFailed marks a VpnService.protect failure. Retrying the
// same unprotected socket creation would route tunnel traffic back into the
// VPN itself, so the current engine must fail closed.
var (
	errSocketProtectionFailed  = errors.New("socket protection failed")
	errSSHAuthenticationFailed = errors.New("SSH authentication failed")
	errSSHHostKeyRejected      = errors.New("SSH host key rejected")
)
