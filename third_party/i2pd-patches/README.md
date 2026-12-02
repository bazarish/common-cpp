# i2pd patch overlay

`common/third_party/i2pd` is the **pristine** PurpleI2P/i2pd submodule, pinned to a
commit on the `openssl` branch. We keep **zero** edits inside the submodule so it
stays trivial to bump against upstream. Every bazarish-specific change to i2pd
lives here as a `*.patch` and is applied to the submodule working tree at CMake
configure time (idempotently) by `common/cmake/I2pdBazarish.cmake`. The applied
patch is never committed into the superproject - only the pristine gitlink is.

## Building

```
cmake -S common -B build
cmake --build build --target i2pd_bazarish
```

This compiles only the router core (`libi2pd`) + `i18n` into `libi2pd_bazarish.a`
(target `Bazarish::I2pd`), and the torrents (`libi2pd_client/Torrents*` with
`I2PService`) into `libi2pd_torrents_bazarish.a` (target `Bazarish::I2pdTorrents`).
The rest of the client-bridge library (SAM, BOB, SOCKS, HTTP/SOCKS
proxy, I2CP server, addressbook, client tunnels) and the daemon (webconsole,
I2PControl, UPnP) are never compiled. Floodfill-server and transit stay
config-gated in the upstream sources (never enable floodfill; pass notransit for
client role).

## Bumping i2pd

```
cd common/third_party/i2pd && git fetch origin openssl && git checkout <new-commit>
cd - && git add common/third_party/i2pd            # record the new gitlink
cmake -S common -B build                            # re-applies the patches
```

If a patch no longer applies after a bump, refresh it: apply by hand against the
new tree, regenerate with `git -C common/third_party/i2pd diff`, and update the
file here.

## Patches

- `0001-libi2pd-log-callback-sink.patch` - adds an `eLogCallback` log destination
  (a `std::function` sink) so an embedder can route i2pd logging into its own log
  system with the severity preserved, and `api::StartI2P(LogSink)`, which puts the
  sink in place before the log thread starts (set afterwards, the thread reads the
  destination while it changes). Drop this patch if/when the feature is merged
  upstream.
- `0002-libi2pd-optional-leaseset-key-persistence.patch` - adds the I2CP parameter
  `i2cp.persistLeaseSetKeys` (default true, i.e. today's behaviour). With it set
  to false a published destination keeps its leaseset encryption keys in memory
  instead of writing them to `destinations/<b32>.<type>.dat`. Those files are
  named after the destination, so on a router that serves one destination per
  user they amount to a plain-text roster of the addresses this installation has
  served. Drop this patch if/when the parameter is merged upstream.
- `0003-libi2pd-datagram-session-routing-path.patch` - adds
  `DatagramSession::GetRoutingPath` / `SetRoutingPath`, so an embedder can read and
  pin the outbound tunnel and remote lease its datagrams to one peer take. Today
  the path is picked at random and kept until it breaks, and the garlic session it
  lives on is private to the datagram session: `GetRoutingSession` can hand back a
  different one while both ends are still setting up, which is exactly when a
  call starts. A call uses it to send each probe on the path being measured and
  its audio on the fastest one. Drop this patch if/when the accessors are merged
  upstream.
- `0004-libi2pd-late-leaseset-privkey.patch` - adds
  `LeaseSetDestination::SetLeaseSetPrivKey`, the `i2cp.leaseSetPrivKey` secret for a
  destination that is already running, adopted on the destination's own thread.
  The parameter is read only when a destination is made, so a destination built
  ahead of time cannot otherwise read the encrypted lease sets that list an
  account it is later given to; presence watches from such a warm destination.
  Drop this patch if/when a setter is merged upstream.
- `0005-libi2pd-banlist-timer-before-service.patch` - `~Transports` deletes its
  three raw timers and then the `io_context`, but the ban-list timer is a
  `unique_ptr` member and was destroyed after its `io_context`: a use-after-free at
  every process exit that ran the router (ASan, 2026-11-09). Drop this patch when
  upstream resets it before deleting the service.
- `0006-libi2pd-encrypted-leaseset-lookup-past-cache.patch` - adds
  `LeaseSetDestination::RequestDestinationWithEncryptedLeaseSetFromNetDb`, a lookup by
  blinded key that asks the netDb even while a current copy is cached.
  `RequestDestinationWithEncryptedLeaseSet` answers from the cache, so the only way to
  look again was to expire the cached copy, which the streams and datagram sessions to
  that destination share. A reply replaces the cached entry with a new object, so what
  those already hold is not touched. Upstreamable as is; drop this patch when merged.
- `0007-libi2pd-readiness-events.patch` - adds
  `LeaseSetDestination::SetLeaseSetChangedHandler`, called each time a destination
  makes its own LeaseSet, and `Tunnels::SetPoolOutboundTunnelCreatedHandler`, called
  once a pool (a destination's or the exploratory one) holds a new outbound tunnel.
  A destination is ready when it has both, and nothing told an embedder when that
  happened, so a wait for readiness could only ask again and again. Drop this patch
  if/when such hooks are merged upstream.
- `0008-libi2pd_client-torrent-cipher-and-data-path.patch` - adds
  `TorrentFile::Cipher`, a transform applied at the torrent offset on every write and
  read, so a torrent keeps plaintext on disk while peers get ciphertext;
  `Torrent::SetDataPath`, data kept apart from the tunnel's directory, so a file is
  seeded from where it is; `Torrent::SetLayout`, a single-file torrent kept on disk as
  several files one after another, the last one shorter than the rest of the torrent and
  read as zeros past its end, so a folder travels as one padded stream;
  `Torrent::SetDataDir`, a folder the data goes into under the torrent's name once it
  is known, so a magnet is saved where the user chose; and
  `TorrentsTunnel::AddTorrent(std::shared_ptr<Torrent>)`, so all of them are set before
  the files open. Offer upstream.
- `0010-libi2pd_client-torrent-sequential.patch` - `Torrent::SetSequential`: pieces are
  requested in order from the first, a peer's suggested piece aside, so a media file can
  be read while it arrives; and `Torrent::GetCompletePrefix`, the bytes from the start
  whose pieces are all in. Offer upstream.
- `0011-libi2pd-reseed-exchange-deadline.patch` - every step of a reseed exchange after
  the connection (proxy connect, HTTP CONNECT, SOCKS, TLS handshake, request, response)
  ends at `RESEED_EXCHANGE_TIMEOUT`. A reseed host that accepted TCP and then stayed
  silent held `NetDb::Start` inside `StartI2P` forever. Offer upstream.
