package native

// Opening what a sync returns (core's session.ts and offline.ts) and finding vaults and items by name or id (the
// SDK's lookup.ts).

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// ───────────────────────────── keys ─────────────────────────────

// keyRing is session.ts KeyRing: unwrapped vault and group keys of one unlocked account.
type keyRing struct {
	keys      *unlockedKeys
	vaultKeys map[string][]byte
	groupKeys map[string]*xwingPrivateKey
}

func newKeyRing(k *unlockedKeys) *keyRing {
	return &keyRing{keys: k, vaultKeys: map[string][]byte{}, groupKeys: map[string]*xwingPrivateKey{}}
}

func groupAAD(groupID string) string { return "group:" + groupID }
func vaultAAD(vaultID string) string { return "vault:" + vaultID }

func (r *keyRing) vaultKey(rec *vaultRecord) ([]byte, error) {
	if k, ok := r.vaultKeys[rec.ID]; ok {
		return k, nil
	}
	with := r.keys.privateKey
	if rec.Via != nil {
		// access through a group: the group key is wrapped to me, the group's private key is encrypted with it
		gk, ok := r.groupKeys[rec.Via.GroupID]
		if !ok {
			holder, err := unwrapVaultKey(rec.Via.EncGroupKey, r.keys.privateKey)
			if err != nil {
				return nil, err
			}
			seed, err := decryptBytes(holder, rec.Via.GroupEncPrivateKey, groupAAD(rec.Via.GroupID))
			if err != nil {
				return nil, err
			}
			if gk, err = newXWingPrivateKey(seed); err != nil {
				return nil, err
			}
			r.groupKeys[rec.Via.GroupID] = gk
		}
		with = gk
	}
	k, err := unwrapVaultKey(rec.EncVaultKey, with)
	if err != nil {
		return nil, err
	}
	r.vaultKeys[rec.ID] = k
	return k, nil
}

type vaultAttrs struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Icon        string `json:"icon"`
	Color       string `json:"color"`
}

// openVault is session.ts openVault.
func openVault(r *keyRing, rec *vaultRecord) (*Vault, error) {
	key, err := r.vaultKey(rec)
	if err != nil {
		return nil, err
	}
	var a vaultAttrs
	if err := decryptJSON(key, rec.EncAttrs, vaultAAD(rec.ID), &a); err != nil {
		return nil, err
	}
	return &Vault{
		ID: rec.ID, Name: a.Name, Description: a.Description, Icon: a.Icon, Color: a.Color, Type: rec.Type,
		Permission: rec.Permission, Permissions: vaultPermissions(rec.Permissions, rec.Permission),
		CreatedAt: rec.CreatedAt, UpdatedAt: rec.UpdatedAt, MemberCount: rec.MemberCount, TravelSafe: rec.TravelSafe,
	}, nil
}

// decryptItem is session.ts decryptItem. The server's record of whether an item is active, archived or deleted wins
// over the copy inside the encrypted item: the server checks permissions on that state.
func decryptItem(key []byte, rec *itemRecord) (*Item, error) {
	pt, err := decryptBytes(key, rec.Enc, rec.ID)
	if err != nil {
		return nil, err
	}
	var it Item
	if err := json.Unmarshal(pt, &it); err != nil {
		return nil, err
	}
	for _, k := range []string{"id", "vaultId", "version"} {
		delete(it.extra, k)
	}
	updated := rec.UpdatedAt
	switch rec.State {
	case "active":
		it.ArchivedAt, it.TrashedAt = nil, nil
	case "archived":
		if it.ArchivedAt == nil {
			it.ArchivedAt = &updated
		}
		it.TrashedAt = nil
	case "trashed":
		if it.TrashedAt == nil {
			it.TrashedAt = &updated
		}
	}
	it.History = nonNil(it.History)
	it.ID, it.VaultID, it.Version = rec.ID, rec.VaultID, rec.Version
	return &it, nil
}

// ───────────────────────────── sync ─────────────────────────────

// records is offline.ts OfflineRecords: the encrypted records, as the server sent them.
type records struct {
	serverTime int64
	vaults     []vaultRecord
	items      map[string]itemRecord
}

// mergeSync is offline.ts mergeSyncRecords: sync answers list every vault, but only the items changed since `since`.
func mergeSync(prev *records, r *syncResponse, full bool) *records {
	items := map[string]itemRecord{}
	if !full && prev != nil {
		maps.Copy(items, prev.items)
	}
	for _, rec := range r.Items {
		if rec.Deleted {
			delete(items, rec.ID)
			continue
		}
		if have, ok := items[rec.ID]; !ok || have.Version <= rec.Version {
			items[rec.ID] = rec
		}
	}
	ids := map[string]bool{}
	for _, v := range r.Vaults {
		ids[v.ID] = true
	}
	for id, it := range items {
		if !ids[it.VaultID] {
			delete(items, id)
		}
	}
	return &records{serverTime: r.ServerTime, vaults: r.Vaults, items: items}
}

// dataset is what lookups work on: the vaults this account can open and their items, decrypted.
type dataset struct {
	vaults []*Vault
	items  map[string]*Item
}

type cachedItem struct {
	rec  itemRecord
	item *Item
}

// applySync is session.ts applySync: opens the vaults and decrypts the items, leaving out what can't be opened.
// cache keeps items decrypted earlier, so a delta sync only decrypts what changed.
func applySync(ring *keyRing, recs *records, cache map[string]cachedItem) *dataset {
	d := &dataset{items: map[string]*Item{}}
	open := map[string]*vaultRecord{}
	for i := range recs.vaults {
		rec := &recs.vaults[i]
		v, err := openVault(ring, rec)
		if err != nil {
			continue
		}
		d.vaults = append(d.vaults, v)
		open[rec.ID] = rec
	}
	for id := range ring.vaultKeys {
		if open[id] == nil {
			delete(ring.vaultKeys, id)
		}
	}
	for id, rec := range recs.items {
		vr := open[rec.VaultID]
		if vr == nil {
			continue
		}
		if c, ok := cache[id]; ok && c.rec == rec {
			d.items[id] = c.item
			continue
		}
		key, err := ring.vaultKey(vr)
		if err != nil {
			continue
		}
		it, err := decryptItem(key, &rec)
		if err != nil {
			continue
		}
		cache[id] = cachedItem{rec: rec, item: it}
		d.items[id] = it
	}
	for id := range cache {
		if d.items[id] == nil {
			delete(cache, id)
		}
	}
	slices.SortStableFunc(d.vaults, func(a, b *Vault) int {
		switch {
		case a.Type == "personal" && b.Type != "personal":
			return -1
		case b.Type == "personal" && a.Type != "personal":
			return 1
		}
		return collateVariant(a.Name, b.Name)
	})
	return d
}

func (d *dataset) vault(id string) *Vault {
	for _, v := range d.vaults {
		if v.ID == id {
			return v
		}
	}
	return nil
}

func (d *dataset) vaultName(id string) string {
	if v := d.vault(id); v != nil {
		return v.Name
	}
	return ""
}

// sortedItems returns the items in a stable order (by id).
func (d *dataset) sortedItems() []*Item {
	return slices.SortedFunc(maps.Values(d.items), func(a, b *Item) int { return cmp.Compare(a.ID, b.ID) })
}

// ───────────────────────────── lookups ─────────────────────────────

func ambiguousError(kind, q string, list []string) *Error {
	h := "Use the " + kind + " id instead"
	if kind == "item" {
		h += ", or name the vault"
	}
	return newError(CodeAmbiguous, "More than one %s matches %q:\n  %s", kind, q, strings.Join(list, "\n  ")).withHint(h + ".")
}

// findVault is lookup.ts findVault: by id, then by name (case-insensitive).
func (d *dataset) findVault(q string) (*Vault, error) {
	for _, v := range d.vaults {
		if v.ID == q {
			return v, nil
		}
	}
	var hits []*Vault
	for _, v := range d.vaults {
		if jsEqualFold(v.Name, q) {
			hits = append(hits, v)
		}
	}
	switch {
	case len(hits) == 1:
		return hits[0], nil
	case len(hits) > 1:
		var list []string
		for _, v := range hits {
			list = append(list, v.ID+"  "+v.Name)
		}
		return nil, ambiguousError("vault", q, list)
	}
	var names []string
	for _, v := range d.vaults {
		names = append(names, v.Name)
	}
	all := strings.Join(names, ", ")
	if all == "" {
		all = "none"
	}
	return nil, newError(CodeNotFound, "No vault %q", q).withHint("Vaults: " + all)
}

type itemQuery struct {
	vault *Vault
	// excludeArchived leaves archived items out (lookup.ts includeArchived: false)
	excludeArchived bool
	includeTrashed  bool
}

// findItem is lookup.ts findItem: by id, then by title (active items first, then archived), then by website host.
func (d *dataset) findItem(q string, o itemQuery) (*Item, error) {
	inScope := func(i *Item) bool { return o.vault == nil || i.VaultID == o.vault.ID }
	if it := d.items[q]; it != nil && inScope(it) {
		return it, nil
	}
	var active, other []*Item
	for _, i := range d.sortedItems() {
		if !inScope(i) || i.Template || (i.trashed() && !o.includeTrashed) {
			continue
		}
		switch {
		case !i.trashed() && !i.archived():
			active = append(active, i)
		case i.archived() || (o.includeTrashed && i.trashed()):
			other = append(other, i)
		}
	}
	tiers := [][]*Item{active, other}
	if o.excludeArchived {
		tiers = tiers[:1]
	}
	match := func(f func(*Item) bool) (*Item, error) {
		for _, list := range tiers {
			var hits []*Item
			for _, i := range list {
				if f(i) {
					hits = append(hits, i)
				}
			}
			if len(hits) == 1 {
				return hits[0], nil
			}
			if len(hits) > 1 {
				var desc []string
				for _, i := range hits {
					desc = append(desc, d.describe(i))
				}
				return nil, ambiguousError("item", q, desc)
			}
		}
		return nil, nil
	}
	if it, err := match(func(i *Item) bool { return jsEqualFold(i.Title, q) }); it != nil || err != nil {
		return it, err
	}
	if it, err := match(func(i *Item) bool {
		for _, w := range i.Websites {
			if w.URL != "" && jsEqualFold(hostname(w.URL), q) {
				return true
			}
		}
		return false
	}); it != nil || err != nil {
		return it, err
	}
	in := ""
	if o.vault != nil {
		in = fmt.Sprintf(" in vault %q", o.vault.Name)
	}
	return nil, newError(CodeNotFound, "No item %q%s", q, in).withHint("Use the item's name or id.")
}

func (d *dataset) describe(i *Item) string {
	vault := i.VaultID
	if v := d.vault(i.VaultID); v != nil {
		vault = v.Name
	}
	extra := ""
	if u := i.PrimaryURL(); u != "" {
		extra = ", " + hostname(u)
	}
	switch {
	case i.trashed():
		extra += ", deleted"
	case i.archived():
		extra += ", archived"
	}
	return fmt.Sprintf("%s  %s  (vault %s%s)", i.ID, i.Title, vault, extra)
}

// defaultVault is lookup.ts defaultVault: the vault asked for, else the Personal vault, else the only vault that can
// take new items.
func (d *dataset) defaultVault(q string) (*Vault, error) {
	if q != "" {
		return d.findVault(q)
	}
	for _, v := range d.vaults {
		if v.Type == "personal" {
			return v, nil
		}
	}
	var editable []*Vault
	for _, v := range d.vaults {
		if v.Can(PermCreateItems) {
			editable = append(editable, v)
		}
	}
	switch len(editable) {
	case 1:
		return editable[0], nil
	case 0:
		return nil, newError(CodeForbidden, "You can't add items to any vault.")
	}
	var names []string
	for _, v := range editable {
		names = append(names, v.Name)
	}
	return nil, newError(CodeInvalid, "Choose a vault: set NewItem.Vault.").withHint("Vaults you can edit: " + strings.Join(names, ", "))
}
