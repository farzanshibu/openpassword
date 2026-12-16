package native

// packages/core/src/permissions.ts: vault permissions as a bitmask. "View items" is enforced by cryptography (only
// those with access get the vault key); creating, editing, archiving and deleting by the server; the rest only by
// the apps — this package honours them the way the TypeScript SDK does.

import "fmt"

// Permission is a set of vault permissions (a bitmask).
type Permission int

// Vault permissions.
const (
	PermViewItems Permission = 1 << iota
	PermCreateItems
	PermEditItems
	PermArchiveItems
	PermDeleteItems
	PermViewAndCopyPasswords
	PermViewItemHistory
	PermImportItems
	PermExportItems
	PermCopyAndShareItems
	PermPrintItems
	PermManageVault
)

var permissionInfo = []struct {
	bit      Permission
	label    string
	requires Permission
}{
	{PermViewItems, "View items", 0},
	{PermCreateItems, "Create items", PermViewItems},
	{PermEditItems, "Edit items", PermViewItems | PermViewAndCopyPasswords},
	{PermArchiveItems, "Archive items", PermViewItems | PermEditItems},
	{PermDeleteItems, "Delete items", PermViewItems | PermEditItems},
	{PermViewAndCopyPasswords, "View and copy passwords", PermViewItems},
	{PermViewItemHistory, "View item history", PermViewItems | PermViewAndCopyPasswords},
	{PermImportItems, "Import items", PermViewItems | PermCreateItems},
	{PermExportItems, "Export items", PermViewItems | PermViewAndCopyPasswords | PermViewItemHistory},
	{PermCopyAndShareItems, "Copy and share items", PermViewItems | PermViewAndCopyPasswords | PermViewItemHistory},
	{PermPrintItems, "Print items", PermViewItems | PermViewAndCopyPasswords | PermViewItemHistory},
	{PermManageVault, "Manage vault", PermViewItems},
}

// AllPermissions is every vault permission.
const AllPermissions Permission = 1<<12 - 1

func normalizePermissions(m Permission) Permission {
	if m <= 0 {
		return 0
	}
	m &= AllPermissions
	for changed := true; changed; {
		changed = false
		for _, p := range permissionInfo {
			if m&p.bit != 0 && m&p.requires != p.requires {
				m |= p.requires
				changed = true
			}
		}
	}
	return m
}

// the presets older servers' three levels stand for
var (
	presetView = normalizePermissions(PermViewItems | PermViewAndCopyPasswords | PermViewItemHistory)
	presetEdit = normalizePermissions(PermViewItems | PermViewAndCopyPasswords | PermViewItemHistory | PermCreateItems | PermEditItems |
		PermArchiveItems | PermDeleteItems | PermImportItems | PermExportItems | PermCopyAndShareItems | PermPrintItems)
)

// vaultPermissions is permissions.ts vaultPermissions: the bitmask, or what an older server's level means.
func vaultPermissions(mask *int, level string) Permission {
	if mask != nil {
		return Permission(*mask)
	}
	switch level {
	case "manage":
		return AllPermissions
	case "edit":
		return presetEdit
	}
	return presetView
}

func (p Permission) label() string {
	for _, i := range permissionInfo {
		if i.bit == p {
			return i.label
		}
	}
	return fmt.Sprintf("permission %d", int(p))
}

// permissionsForSave is permissions.ts permissionsForSave (no moves or imports: this package doesn't make them).
func permissionsForSave(prev *Item, next *Item) []Permission {
	if prev == nil {
		need := []Permission{PermCreateItems}
		switch next.recordState() {
		case "archived":
			need = append(need, PermArchiveItems)
		case "trashed":
			need = append(need, PermDeleteItems)
		}
		return need
	}
	from, to := prev.recordState(), next.recordState()
	switch {
	case from == to:
		return []Permission{PermEditItems}
	case from == "trashed" || to == "trashed":
		return []Permission{PermEditItems, PermDeleteItems}
	}
	return []Permission{PermEditItems, PermArchiveItems}
}
