# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Which object here a row of a source is.

A row keeps the object it was matched with or that was created for it, by its
id over there (ImportedObject), whatever either side is called now. Without
such an entry the name decides, but never for an object that is another row
of the source: one of the two was renamed, and the import would make one of
them. What the snapshot refers to by name goes the same way.

Known answers for a snapshot (preview and import), Linked for the data a
device brings when it links, long after the snapshot, and Names by name alone."""

from accounts.models import Role, User
from alerts.models import AlertTemplate
from automation.models import Policy
from clients.models import Client, Site
from core.models import CustomField, GlobalKVStore, URLAction
from reporting.models import ReportDataQuery, ReportHTMLTemplate, ReportTemplate
from scripts.models import Script, ScriptSnippet

from .models import ImportedObject

# kind: (import part, list of the snapshot, model, fields that make its name);
# the list and the model name these fields alike, apart from the sites
KINDS = {
    "client": ("clients", "clients", Client, ("name",)),
    "site": ("clients", "", Site, ("client__name", "name")),
    "custom_field": ("custom_fields", "custom_fields", CustomField, ("model", "name")),
    "script": ("scripts", "scripts", Script, ("name", "shell")),
    "snippet": ("snippets", "snippets", ScriptSnippet, ("name",)),
    "keystore": ("keystore", "keystore", GlobalKVStore, ("name",)),
    "url_action": ("url_actions", "url_actions", URLAction, ("name",)),
    "alert_template": ("alert_templates", "alert_templates", AlertTemplate, ("name",)),
    "policy": ("policies", "policies", Policy, ("name",)),
    "role": ("roles", "roles", Role, ("name",)),
    "user": ("users", "users", User, ("username",)),
    "report_html": ("reports", "report_html", ReportHTMLTemplate, ("name",)),
    "report_query": ("reports", "report_queries", ReportDataQuery, ("name",)),
    "report_template": ("reports", "report_templates", ReportTemplate, ("name",)),
}
# placeholders in scripts name these two, and there the case counts
EXACT = ("snippet", "keystore")
TAKEN = (
    "the name is used here by {}, which came from this source under another "
    "name; rename that one here, then import again"
)
BATCH = 1000


def _key(kind: str, names) -> tuple:
    return tuple(names) if kind in EXACT else tuple(n.lower() for n in names)


def _title(kind: str, names) -> str:
    # the name alone, without the kind of a field or the shell of a script
    if kind == "custom_field":
        return names[1]
    return names[0] if kind == "script" else " / ".join(names)


def _rows(snap, kind: str) -> list[tuple]:
    # (names, row)
    if kind == "site":
        return [
            ((c["name"], s["name"]), s)
            for c in snap.get("clients", [])
            for s in c["sites"]
        ]
    _, listed, _, fields = KINDS[kind]
    return [(tuple(r[f] for f in fields), r) for r in snap.get(listed, [])]


class Names:
    """The objects here by name."""

    def __init__(self):
        self._names, self._index = {}, {}

    def here(self, kind: str) -> dict:
        """{pk: names}, the oldest first"""
        if kind not in self._names:
            _, _, model, fields = KINDS[kind]
            rows = model.objects.order_by("pk").values_list("pk", *fields)
            self._names[kind] = {pk: tuple(names) for pk, *names in rows}
        return self._names[kind]

    def named(self, kind: str, *names) -> list[int]:
        if kind not in self._index:
            index = self._index[kind] = {}
            for pk, its in self.here(kind).items():
                index.setdefault(_key(kind, its), []).append(pk)
        return self._index[kind].get(_key(kind, names), [])

    def pks(self, kind: str, *names) -> list[int]:
        return self.named(kind, *names)

    def pk(self, kind: str, *names) -> int | None:
        # the oldest one when names repeat
        return next(iter(self.pks(kind, *names)), None)

    def script(self, ref) -> int | None:
        return self.pk("script", ref["name"], ref["shell"]) if ref else None


class Linked(Names):
    """What the stored devices of a source refer to. were: what a device that
    is not listed over there any more keeps, see Known._leave_names."""

    def __init__(self, source, were=()):
        super().__init__()
        self._source, self._entries = source, {}
        self._were = {(kind, tuple(key)): pk for kind, key, pk in were}

    def pks(self, kind: str, *names) -> list[int]:
        if pk := self._were.get((kind, _key(kind, names))):
            return [pk] if pk in self.here(kind) else []
        if kind not in self._entries:
            # of two entries of one name the older one: the devices were
            # stored before the name went to the other, see Known.record
            rows = self._source.known.filter(kind=kind).order_by("-pk")
            here = self.here(kind)
            self._entries[kind] = {
                tuple(e.key): e.local_id for e in rows if e.local_id in here
            }
        entries = self._entries[kind]
        if pk := entries.get(_key(kind, names)):
            return [pk]
        # one that has another name over there is not meant
        others = set(entries.values())
        return [pk for pk in self.named(kind, *names) if pk not in others]


class Known(Names):
    """The rows of a source's snapshot and what is here. planned: for the
    preview, where what the import would create counts as here."""

    def __init__(self, source, planned: bool = False):
        super().__init__()
        self.source, self.planned = source, planned
        # called with the number of rows done, see engine.run
        self.tell, self._done = lambda done: None, 0
        self.snap = source.snapshot or {}
        self._rows = {
            kind: {_key(kind, r[0]): r for r in _rows(self.snap, kind)}
            for kind in KINDS
        }
        self._found, self._left = {}, {}
        # {(kind, ref): key}; an id listed twice is the first row's
        self._refs = {}
        for kind, rows in self._rows.items():
            for key, (_, row) in rows.items():
                if row.get("ref"):
                    self._refs.setdefault((kind, row["ref"]), key)
        self._entries = {(e.kind, e.ref): e for e in source.known.order_by("pk")}
        self._stale = [self._entries.pop(at).pk for at in self._reused()]

    def _reused(self) -> list[tuple]:
        """Entries of ids that are other objects by now: another server
        answers at the address, or an older state of it was restored."""
        ret = []
        for at, entry in self._entries.items():
            if entry.stamp and at in self._refs:
                stamp = self._row(at).get("stamp")
                if stamp and stamp != entry.stamp:
                    ret.append(at)
        if ret:
            # clients, sites, scripts, snippets and users come without a
            # time: then only one that kept its name is the same
            ret += [
                at
                for at, entry in self._entries.items()
                if not entry.stamp and tuple(entry.key) != self._refs.get(at)
            ]
        return ret

    def _row(self, at: tuple) -> dict:
        return self._rows[at[0]][self._refs[at]][1]

    def _entry(self, kind: str, key: tuple):
        ref = self._rows[kind][key][1].get("ref")
        if self._refs.get((kind, ref)) != key:
            return None
        return self._entries.get((kind, ref))

    def _match(self, kind: str) -> dict:
        """{key: pk here, or None}; fills _left as well"""
        if kind in self._found:
            return self._found[kind]
        here = self.here(kind)
        found, left = {}, {}
        others = {e.local_id: e for e in self._entries.values() if e.kind == kind}
        if kind == "site":
            clients, sites = self._match("client"), {}
            rows = Site.objects.order_by("pk").values_list("pk", "client_id", "name")
            for pk, client, name in rows:
                sites.setdefault((client, name.lower()), []).append(pk)
        for key in self._rows[kind]:
            entry = self._entry(kind, key)
            if entry and entry.local_id in here:
                found[key] = entry.local_id
                continue
            found[key] = None
            if kind != "site":
                same = self.named(kind, *key)
            elif self._left["client"].get(key[:1]):
                left[key] = f"client {self._rows[kind][key][0][0]} is not here"
                continue
            else:
                same = sites.get((clients[key[:1]], key[1]), [])
            free = [pk for pk in same if self._free(others.get(pk), key)]
            if free:
                found[key] = free[0]
            elif same:
                left[key] = TAKEN.format(self._called(others[same[0]]))
        self._found[kind], self._left[kind] = found, left
        return found

    def _free(self, entry, key: tuple) -> bool:
        # deleted over there and made again under the same name
        return entry is None or (
            (entry.kind, entry.ref) not in self._refs and tuple(entry.key) == key
        )

    def _called(self, entry) -> str:
        at = entry.kind, entry.ref
        if at not in self._refs:
            return "another one"
        return f'"{_title(entry.kind, self._rows[entry.kind][self._refs[at]][0])}"'

    def listed(self, kind: str) -> list[tuple]:
        """(names, row) of the snapshot"""
        return list(self._rows[kind].values())

    def each(self, rows):
        """The rows of a part one by one, counted for who waits for it."""
        for row in rows:
            yield row
            self._done += 1
            self.tell(self._done)

    def lists(self, kind: str, *names) -> bool:
        return _key(kind, names) in self._rows[kind]

    def pks(self, kind: str, *names) -> list[int]:
        key = _key(kind, names)
        if key not in self._rows[kind]:
            return self.named(kind, *names)
        pk = self._match(kind)[key]
        return [] if pk is None else [pk]

    def why(self, kind: str, *names) -> str:
        """Why a row is left out, "" when it is not."""
        self._match(kind)
        return self._left[kind].get(_key(kind, names), "")

    def new(self, kind: str, *names) -> bool:
        """Whether a row is neither here nor left out."""
        return (
            self.lists(kind, *names)
            and not self.pks(kind, *names)
            and not self.why(kind, *names)
        )

    def has(self, kind: str, *names) -> bool:
        return bool(self.pks(kind, *names)) or (self.planned and self.new(kind, *names))

    def renamed(self, kind: str, *names) -> str:
        """What a row that is here is called here, "" when just that."""
        mine = _title(kind, self.here(kind)[self.pk(kind, *names)])
        same = _key(kind, [mine]) == _key(kind, [_title(kind, names)])
        return "" if same else mine

    def leave(self, why: str, kind: str, *names) -> None:
        self._match(kind)
        self._left[kind][_key(kind, names)] = why

    def add(self, obj, kind: str, *names) -> None:
        """obj was created for a row."""
        self._match(kind)[_key(kind, names)] = obj.pk

    def record(self, part: str) -> None:
        """Writes what the rows of an imported part are here, in its
        transaction. A name changed over there waits for the devices: until
        they are stored again they refer to the old one."""
        known = self.source.known
        known.filter(pk__in=self._stale).delete()
        if part == "devices":
            self._rename()
            return
        kinds = [kind for kind, (its, *_) in KINDS.items() if its == part]
        owners = {(e.kind, e.local_id): e for e in self._entries.values()}
        rows, gone = [], []
        for at, key in self._refs.items():
            kind, ref = at
            if kind not in kinds or (pk := self._match(kind)[key]) is None:
                continue
            entry = self._entries.get(at)
            stamp = self._row(at).get("stamp") or (entry.stamp if entry else "")
            if entry and (entry.local_id, entry.stamp) == (pk, stamp):
                continue
            if (owner := owners.get((kind, pk))) and owner is not entry:
                gone.append(owner.pk)
            rows.append(
                ImportedObject(
                    source=self.source,
                    kind=kind,
                    ref=ref,
                    key=list(key),
                    local_id=pk,
                    stamp=stamp,
                )
            )
        known.filter(pk__in=gone).delete()
        ImportedObject.objects.bulk_create(
            rows,
            batch_size=BATCH,
            update_conflicts=True,
            unique_fields=["source", "kind", "ref"],
            update_fields=["local_id", "stamp"],
        )

    def _rename(self) -> None:
        changed, gone, were = [], [], []
        for at, entry in self._entries.items():
            key = self._refs.get(at)
            was = [entry.kind, entry.key, entry.local_id]
            if key is None:
                # its name went to a row that is still there
                if tuple(entry.key) in self._rows[at[0]]:
                    gone.append(entry.pk)
                    were.append(was)
            elif tuple(entry.key) != key:
                entry.key = list(key)
                changed.append(entry)
                were.append(was)
        self.source.known.filter(pk__in=gone).delete()
        ImportedObject.objects.bulk_update(changed, ["key"], batch_size=BATCH)
        if were:
            self._leave_names(were)

    def _leave_names(self, were: list) -> None:
        """A device that is not listed over there any more is not stored again:
        it keeps what its names meant, of a name used twice the first."""
        listed = [d["ref"] for d in self.snap.get("devices", [])]
        for device in self.source.devices.exclude(ref__in=listed):
            data = device.data or {}
            every = [*data.get("were", []), *were]
            first = {(w[0], tuple(w[1])): w for w in reversed(every)}
            device.data = {**data, "were": list(first.values())}
            device.save(update_fields=["data"])
