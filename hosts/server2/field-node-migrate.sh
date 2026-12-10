# field's three packages -> field-node (0343): run as root before theater starts (host-theater's
# ExecStartPre), so nothing is open. field-node keeps each part's files one directory down under its
# dir (field-node docs/HOST.md, "The state moves, unchanged"):
#   /var/lib/host/field-node/          (field's store)      -> /var/lib/host/field-node/node/
#   /var/lib/host/field-peer/peers/    (cursors, refusals)  -> /var/lib/host/field-node/peer/peers/
#   /var/lib/host/field-gate/gate/     (the gate's state)   -> /var/lib/host/field-node/gate/gate/
# The store's files are the same: field-node's store, paths, eventmodel and idmodel modules are
# field v0.1.40's but for their require paths (diffed, 12-10), and the seen chain is still named and
# signed server2-node; the peer's cursors are still server3 and server3-push. So the chain goes on
# from its head and the peer from its cursors. Keys stay in /var/lib/host/keys. Each move is done
# once: what it moves is gone from field's place, so a later start does nothing. What's left in
# field-peer and field-gate (field's peer.pub, the old gate-keys) is left there.
set -eu
d=/var/lib/host/field-node
# the store: everything at the top of field's dir, moved into node/ by way of .node-new (an
# interrupted move goes on from there). field's store keeps its name in a file called node
# (store.wisp field-start), so it's moved once node isn't a directory yet. Its other names (events,
# blobs, seen, seen-*, unseen, ids, subs, rules, scope-index) are none of peer and gate, which stay
if [ ! -d $d/node ] && { [ -e $d/events ] || [ -e $d/.node-new ]; }; then
  mkdir -p $d/.node-new
  find $d -mindepth 1 -maxdepth 1 ! -name .node-new ! -name peer ! -name gate -exec mv -t $d/.node-new {} +
  mv $d/.node-new $d/node
  echo "field-node-migrate: field's store moved to $d/node"
fi
# the peer's cursors and the gate's state: field's, if they're still there. Anything a start made in
# their place before this ran is set aside beside them (.unmigrated-<time>), not deleted
aside() { if [ -e "$1" ]; then mv "$1" "$(dirname "$1")/.$(basename "$1").unmigrated-$(date +%s)"; fi; }
if [ -d /var/lib/host/field-peer/peers ]; then
  install -d -m 0700 -o host -g host $d/peer
  aside $d/peer/peers
  mv /var/lib/host/field-peer/peers $d/peer/peers
  echo "field-node-migrate: field's peer cursors moved to $d/peer/peers"
fi
if [ -d /var/lib/host/field-gate/gate ]; then
  install -d -m 0700 -o host -g host $d/gate
  aside $d/gate/gate
  mv /var/lib/host/field-gate/gate $d/gate/gate
  echo "field-node-migrate: field's gate state moved to $d/gate/gate"
fi
# each part's directory, the host user's: the parts can't make them (each is limited to its own)
install -d -m 0700 -o host -g host $d/node $d/peer $d/gate
