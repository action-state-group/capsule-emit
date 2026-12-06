// SPDX-License-Identifier: Apache-2.0

package evidencebook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"sort"
)

// The host tick's tree (evidencebook#1085; agent-action-capsule's
// spec/host-log-witness-v0.md, cited as HLW, §2.2): a binary tree of depth
// HostDepth whose leaves are PLW's (cadenceLeaf) at each member's slot and
// whose interior nodes are cadenceNode. A subtree that holds no leaf takes a
// value only the host can derive, from the tick's seed and the subtree's level
// and index, so the host computes about HostDepth hashes per member and never
// the 2^32 empty positions.

// HostDepth is the host tree's depth. 32 keeps slot collisions rare at any
// number of members (HLW §2.2 step 4).
const HostDepth = 32

// HostMaxMembers is the most members a host takes (HLW §2.2).
const HostMaxMembers = 1 << 16

// hostSlot is a member's position in a tick: the first 8 octets of
// SHA-256(tick salt ‖ key id ‖ 0x00 ‖ log id), big-endian, modulo 2^32.
func hostSlot(tickSalt []byte, keyID, logID string) uint64 {
	h := sha256.New()
	h.Write(tickSalt)
	h.Write([]byte(keyID))
	h.Write([]byte{0})
	h.Write([]byte(logID))
	return binary.BigEndian.Uint64(h.Sum(nil)[:8]) % (1 << HostDepth)
}

// hostTickValue is the host log entry of a tick: SHA-256(0x04 ‖ uint8(depth)
// ‖ tick salt ‖ root), so a chain must use the salt and depth the host
// committed to.
func hostTickValue(tickSalt, root []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0x04, HostDepth})
	h.Write(tickSalt)
	h.Write(root)
	return h.Sum(nil)
}

// hostEmpty is the root of the empty subtree at level and index:
// HMAC-SHA-256(seed, uint8(level) ‖ uint32be(index)).
func hostEmpty(seed []byte, level int, index uint64) []byte {
	var msg [5]byte
	msg[0] = byte(level)
	binary.BigEndian.PutUint32(msg[1:], uint32(index))
	m := hmac.New(sha256.New, seed)
	m.Write(msg[:])
	return m.Sum(nil)
}

type hostNodeKey struct {
	level int
	index uint64
}

// hostTree is one tick's tree over leaves by slot.
type hostTree struct {
	seed   []byte
	slots  []uint64 // sorted
	leaves map[uint64][]byte
	memo   map[hostNodeKey][]byte
}

func newHostTree(seed []byte, leaves map[uint64][]byte) *hostTree {
	slots := make([]uint64, 0, len(leaves))
	for s := range leaves {
		slots = append(slots, s)
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i] < slots[j] })
	return &hostTree{seed: seed, slots: slots, leaves: leaves, memo: map[hostNodeKey][]byte{}}
}

func (t *hostTree) node(level int, index uint64) []byte {
	lo, hi := index<<level, (index+1)<<level
	i := sort.Search(len(t.slots), func(i int) bool { return t.slots[i] >= lo })
	if i == len(t.slots) || t.slots[i] >= hi {
		return hostEmpty(t.seed, level, index)
	}
	if level == 0 {
		return t.leaves[lo]
	}
	key := hostNodeKey{level, index}
	if v, ok := t.memo[key]; ok {
		return v
	}
	v := cadenceNode(t.node(level-1, 2*index), t.node(level-1, 2*index+1))
	t.memo[key] = v
	return v
}

func (t *hostTree) root() []byte { return t.node(HostDepth, 0) }

// path is the sibling at each height of the leaf at slot, leaf level first.
func (t *hostTree) path(slot uint64) [][]byte {
	out := make([][]byte, HostDepth)
	for l := 0; l < HostDepth; l++ {
		out[l] = t.node(l, (slot>>l)^1)
	}
	return out
}
