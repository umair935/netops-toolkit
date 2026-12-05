"""Parse Cisco IOS style configuration into a tree of lines."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Line:
    text: str
    number: int
    children: list[Line] = field(default_factory=list)

    def child(self, pattern: str) -> Line | None:
        rx = re.compile(pattern)
        return next((c for c in self.children if rx.search(c.text)), None)

    def has_child(self, pattern: str) -> bool:
        return self.child(pattern) is not None

    def child_value(self, pattern: str) -> str | None:
        """First capture group of the first child matching pattern."""
        rx = re.compile(pattern)
        for c in self.children:
            m = rx.search(c.text)
            if m:
                return m.group(1)
        return None


@dataclass
class Config:
    hostname: str
    source: str
    lines: list[Line]

    @classmethod
    def parse(cls, text: str, source: str = "<string>") -> Config:
        root = Line("", 0)
        stack: list[tuple[int, Line]] = [(-1, root)]
        for number, raw in enumerate(text.splitlines(), 1):
            if not raw.strip() or raw.strip() == "!" or raw.lstrip().startswith("!"):
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            line = Line(raw.strip(), number)
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack[-1][1].children.append(line)
            stack.append((indent, line))
        hostname = next((ln.text.split(None, 1)[1] for ln in root.children
                         if ln.text.startswith("hostname ") and len(ln.text.split()) > 1), Path(source).stem)
        return cls(hostname, source, root.children)

    @classmethod
    def load(cls, path: str | Path) -> Config:
        p = Path(path)
        return cls.parse(p.read_text(encoding="utf-8", errors="replace"), str(p))

    def find(self, pattern: str) -> list[Line]:
        rx = re.compile(pattern)
        return [ln for ln in self.lines if rx.search(ln.text)]

    def has(self, pattern: str) -> bool:
        return bool(self.find(pattern))

    def interfaces(self) -> list[Interface]:
        return [Interface.from_line(ln) for ln in self.find(r"^interface ")]


@dataclass
class Interface:
    name: str
    line: Line
    description: str
    shutdown: bool
    mode: str            # access, trunk, routed or unknown
    access_vlan: int | None
    allowed_vlans: str | None  # raw allowed list on a trunk, None means all
    ip_address: str | None

    @classmethod
    def from_line(cls, line: Line) -> Interface:
        name = line.text.split(None, 1)[1]
        mode_text = line.child_value(r"^switchport mode (\S+)")
        ip = line.child_value(r"^ip address (\S+ \S+)")
        if mode_text in ("access", "trunk"):
            mode = mode_text
        elif ip or line.has_child(r"^no switchport") or name.lower().startswith(("vlan", "loopback")):
            mode = "routed"
        elif line.has_child(r"^switchport access vlan"):
            mode = "access"
        else:
            mode = "unknown"
        vlan = line.child_value(r"^switchport access vlan (\d+)")
        allowed = line.child_value(r"^switchport trunk allowed vlan (?:add )?(\S+)")
        return cls(
            name=name,
            line=line,
            description=line.child_value(r"^description (.+)") or "",
            shutdown=line.has_child(r"^shutdown$"),
            mode=mode,
            access_vlan=int(vlan) if vlan else (1 if mode == "access" else None),
            allowed_vlans=allowed,
            ip_address=ip,
        )

    @property
    def is_physical(self) -> bool:
        return not re.match(r"(?i)(vlan|loopback|port-channel|tunnel|null)", self.name)


def expand_vlan_list(text: str) -> set[int]:
    """'10,20-22' -> {10, 20, 21, 22}. 'all' or 'none' handled by callers."""
    out: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            out.update(range(int(start), int(end) + 1))
        else:
            out.add(int(part))
    return out
