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
- `0008-libi2pd_client-torrents.patch` - bazarish's needs of the torrents:
  `TorrentFile::Cipher`, a transform at the torrent offset on every write and read, so
  plaintext stays on disk while peers get ciphertext; `Torrent::SetDataPath`, data
  seeded from where it is; `Torrent::SetLayout`, a single-file torrent kept on disk as
  several files, the last one read as zeros past its end, so a folder travels as one
  padded stream, and the info of more than one file is malformed under a layout;
  `Torrent::SetFresh`, a torrent added by its hash whose info names files already there
  fails with `eTorrentErrorDataExists` instead of taking them as its data;
  `Torrent::IsPlaced`, set once the files have their paths on disk; `Torrent::SetDataDir`, where a magnet's data goes under the torrent's
  name; `TorrentsTunnel::AddTorrent(std::shared_ptr<Torrent>)`, so all of them are set
  before the files open; `Torrent::SetSequential` and `Torrent::GetCompletePrefix`, so
  a media file is read while it arrives, its pieces asked for only a few past the first one
  missing; `TorrentStorage`, a torrent's bytes read and written at the torrent offset somewhere
  other than files here, so a gateway runs a torrent whose files stay with its client;
  a `TorrentsTunnel` with no torrents folder writes, reads and removes no `.torrent` or
  `.magnet` file, and `Torrent::SetResume` gives a torrent its pieces in place of a
  `.resume` file, which it then never writes, so the embedder keeps all of that in its
  own encrypted store.
  Requests a silent peer never answered are asked again.
  `TorrentsNetwork` and `TorrentsStream` are what the torrents reach peers and trackers
  through, so they run where there is no `ClientDestination`: over a router's SAM bridge
  as much as on the embedded router (`CreateDestinationTorrentsNetwork`). `TorrentsTunnel`
  is no `I2PService`: it keeps its own connections and random numbers, and
  `TorrentsAsyncStream` carries the HTTP trackers. Without a destination there are no
  datagrams, so the DHT and datagram trackers are refused there and logged.
- `0009-libi2pd-config-file-for-embedders.patch` - adds `config::ParseConfigFile`, which
  reads a config file like `ParseConfig` but throws `std::runtime_error` instead of
  ending the process, and returns the names of the options the file sets. An embedder
  reads the user's `i2pd.conf` with it: a typo there must refuse the router, not exit
  the program around it, and the names let it refuse what only i2pd's daemon applies.
  Drop this patch if/when an equivalent is merged upstream.
- `0010-libi2pd-cleanse-private-keys.patch` - `PrivateKeys` and `B33OfflineKeys` wipe
  their private bytes with `OPENSSL_cleanse` when destroyed or overwritten, and the
  blinded private key of an encrypted leaseset is wiped the same way instead of by a
  `memset` the compiler may drop. Drop this patch if/when upstream wipes them.
- `0011-libi2pd-synack-timeout.patch` - an outgoing stream whose follow-on packets
  overtake the responder's SYN waits for it 19.5 s from the first of them and is then
  reset as before: the responder repeats the SYN every 9 s, first over the path that lost
  it and then over another; upstream resets it after 200 ms, which ends
  a request the repeat would have completed. An incoming stream keeps the 200 ms. The
  SYN's arrival replaces the wait with the usual ack delay. Drop this patch if/when
  upstream gives outgoing streams a wait of their own.
- `0012-libi2pd-reseed-counts-accepted.patch` - a reseed archive counts the routers the
  netdb accepted. Upstream also counts those it rejected as expired or unusable, so an
  archive older than 27 hours ends the reseed with no router known and the other servers
  are never asked. Drop this patch if/when upstream counts them so.
- `0013-libi2pd-pending-transport-weak.patch` - `Transports::SendMessages` gives a future of a
  weak pointer to the session it took. A tunnel that sent once keeps that future until it sends
  again, and with a strong pointer in it the session too: past `Transports::Stop`, which deletes
  the SSU2 and NTCP2 servers the session's timers and sockets belong to, so the tunnel's end was
  a use-after-free (ASan, 2026-12-27, at process exit). Drop this patch if/when upstream holds
  it weakly.
