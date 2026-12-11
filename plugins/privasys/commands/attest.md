---
description: Verify the hardware attestation of a Privasys confidential app
argument-hint: "[app name or id]"
---

Verify the enclave behind a Privasys app. Target: $ARGUMENTS

Use the `attest` MCP tool (or `privasys apps attest <app>`; before CLI v0.70, `privasys attest <app>`):

1. Run a full attestation: the CLI connects to the enclave directly over RA-TLS, challenges it with a fresh nonce, and verifies the TEE quote against the attestation server, then checks that the enclave is this app (`app_checked`).
2. Report the verdict plainly: verified or not, the measurement (`measurement.mr`), and the TCB status. When the result has `key_exportable`, say whether a person can export the app's key: `exportable`, `not exportable`, or `unknown` (never report unknown as not exportable). If the user gave an expected measurement, pass it as `mr`: `sgx:<mrenclave>`, `tdx:<mrtd>:<rtmr1>:<rtmr2>` or `snp:<measurement>`. Also compare it with `measurement.mr` yourself: a CLI older than v0.70 has no `mr` and answers "verified" without that check, so a result with no `measurement` means it was not compared. The three TDX values go together; never accept one of them alone as proof of the code.
3. If verification fails, do not soften it. State that the endpoint must not be trusted and show the failure reason.
