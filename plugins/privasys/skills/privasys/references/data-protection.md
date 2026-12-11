# How your data is protected

When an app stores data on Privasys, the storage is encrypted with a **data key
that belongs to you**, the app owner. The platform never sees that key in the
clear, and you decide which code is allowed to read your data.

## Where the key lives

The data-encryption key (DEK) is generated inside confidential hardware (the
vault is itself a set of SGX enclaves) and held split across a **constellation**
of vaults using Shamir secret sharing (k-of-n). At runtime the app enclave
reconstructs the key over RA-TLS directly from the vaults; the management platform
is only a relay and never holds the key. So a fully compromised platform still
cannot read your data.

## You authorize which code reads your data

The key is bound to a precise **measurement**: the enclave's identity plus the
exact app code (image digest / code hash). When you deploy a new version, or the
enclave itself is upgraded, the measurement changes and the vault **locks the
key** until you, the owner, approve the new measurement:

- `apps_versions_pending` shows the new measurement and per-vault progress.
- `apps_versions_promote` (or guided `apps upgrade`) approves it.
- The platform **cannot** approve for you. Until you do, the data stays locked and
  intact on the encrypted volume.

Because builds are reproducible, you can check the digest you are approving
against the source before you release the key to it.

## Other controls

- **Key rotation** (`apps_rotate_key`): rotate the key without re-encrypting the
  data (the per-volume key is re-wrapped, not the data re-written). The key is
  bound to the image that runs, so without a version it is rotated for the
  running version. On keys whose vaults require the owner's approval for every
  change, deleting the previous key afterwards needs the owner's tap in the
  wallet (the CLI asks for it; an assistant cannot give it).
- **Retiring an old version** (`apps_retire_measurement`): stop releasing the
  key to a superseded build. On those keys the owner approves the exact new
  policy, after the CLI has checked it retires only that build.
- **Owner-approved upgrades survive data**: approved upgrades reattach the same
  encrypted volume, so data persists across upgrades you allowed and is denied to
  ones you did not.

## Exporting your key (your data, your key)

An app's key is **not exportable by default**: only the app's own enclave reads
it. The owner chooses an exportable key when the app is created
(`apps_create` with `exportable: true`, `privasys apps create --exportable`),
byok included, and the choice is locked with the key for its whole life. Then the
owner and the members the owner chooses can export it, each with a wallet
approval. This choice belongs to the human: ask, never set it on your own.

A key that is not exportable cannot be recovered by anyone if its vaults are
lost, so an owner who needs recovery chooses exportable, or byok and keeps their
own copy. `attest` shows the choice as `key_exportable` (OID 6.2), and
`apps_export_key` says plainly when a key is not exportable or the caller is not
one of its exporters, before anything is asked.

Exporting an exportable key (portability, escrow, no lock-in) is a deliberate,
**dangerous** operation:

- It writes the raw key to a **local file you name**, on the user's own machine.
- The key material must **never** be shown in a chat, returned by a tool, logged,
  or sent to any service or model. An assistant must only trigger the export to a
  local file, confirm with the human first, and never read the key back.

More: [docs.privasys.org/solutions/enclave-vaults/overview](https://docs.privasys.org/solutions/enclave-vaults/overview).
