"""Offline, source-scoped conversion of known IPv6 proxy entries to IPv4.

Only literal operator tables are read; scripts are never evaluated or fetched.
A remaining IPv6 entry is unverified, not evidence that the proxy is dead.
"""
from __future__ import annotations

import copy
from functools import lru_cache
import ipaddress
import json
import re


_INVALID = "ipv4_mapping_invalid"
_MAP_NAMES = frozenset({"rules", "v6ToV4", "V6_TO_V4"})
_NON_PROXIES = frozenset({"direct", "reject", "reject-drop", "pass", "compatible",
                          "global", "select", "url-test", "fallback", "load-balance",
                          "relay", "dns"})
_BRACKETED = re.compile(r"\[([^\[\]]+)\](?::([0-9]+))?\Z")
_JS_TOKEN = re.compile(
    r"(?P<skip>\s+|//[^\r\n]*|/\*[\s\S]*?(?:\*/|$))"
    r"|(?P<quoted>\"(?:\\[\s\S]|[^\"\\\r\n])*\"|'(?:\\[\s\S]|[^'\\\r\n])*')"
    r"|(?P<opaque>/(?![/*])(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\]\\\r\n])*\]|[^/\\\[\r\n])+/[a-z]*)"
    r"|(?P<word>[A-Za-z_$][\w$]*)|(?P<symbol>[\s\S])"
)


def _ipv6(value):
    """Return an unscoped IPv6Address for a literal string, otherwise None."""
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return ipaddress.IPv6Address(value)
    except ipaddress.AddressValueError:
        return None


def _ipv4(value):
    """Return a canonical IPv4 string for a literal string, otherwise None."""
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError:
        return None


def _port(value):
    """Return a valid integer port for an integer or decimal string, else None."""
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        digits = value.lstrip("0") or "0"
        value = int(digits) if len(digits) <= 5 else None
    return value if type(value) is int and 1 <= value <= 65535 else None


def _mapping_key(value):
    """Return a canonical (IPv6, optional port) key, preserving legacy priority."""
    if not isinstance(value, str):
        return None
    bracketed = _BRACKETED.fullmatch(value)
    if bracketed:
        address = _ipv6(bracketed[1])
        port = _port(bracketed[2])
        if address is not None and (bracketed[2] is None or port is not None):
            return str(address), port
        return None
    # Historical Sub-Store tables treat a valid decimal suffix as a port first.
    prefix, separator, suffix = value.rpartition(":")
    address, port = _ipv6(prefix), _port(suffix)
    if separator and address is not None and port is not None:
        return str(address), port
    address = _ipv6(value)
    return (str(address), None) if address is not None else None


def _json_object(pairs):
    """Return a JSON object from pairs, rejecting conflicting duplicate keys."""
    result = {}
    for key, value in pairs:
        if key in result and result[key] != value:
            raise ValueError(_INVALID) from None
        result[key] = value
    return result


def _explicit_table(text):
    """Validate explicit JSON and return canonical mappings with sanitized errors."""
    if not isinstance(text, str):
        raise ValueError(_INVALID) from None
    if text == "":
        return {}
    try:
        parsed = json.loads(text, object_pairs_hook=_json_object)
    except (ValueError, RecursionError):
        parsed = None
    # Raise outside the decoder's exception context, which can contain secrets.
    if not isinstance(parsed, dict):
        raise ValueError(_INVALID) from None
    table = {}
    for key, value in parsed.items():
        endpoint, target = _mapping_key(key), _ipv4(value)
        if endpoint is None or target is None or (endpoint in table and table[endpoint] != target):
            raise ValueError(_INVALID) from None
        table[endpoint] = target
    return table


def _template_end(content, start):
    """Return the end of one opaque nested template from start, or None if invalid."""
    index = start + 1
    depths = [0]
    while index < len(content):
        if depths[-1] == 0:
            if content[index] == "\\":
                index += 2
            elif content[index] == "`":
                depths.pop()
                index += 1
                if not depths:
                    return index
            elif content.startswith("${", index):
                depths.append(1)
                index += 2
            else:
                index += 1
            continue
        match = _JS_TOKEN.match(content, index)
        token = match.group()
        index = match.end()
        if match.lastgroup != "symbol":
            continue
        if token == "`":
            depths.append(0)
        elif token == "{":
            depths[-1] += 1
        elif token == "}":
            depths[-1] -= 1
            if depths[-1] == 0:
                depths.pop()
        elif token in {"'", '"', "/"}:
            return None
    return None


def _script_tokens(content):
    """Tokenize script text, emitting one opaque token per complete nested template."""
    tokens = []
    index = 0
    while index < len(content):
        match = _JS_TOKEN.match(content, index)
        index = match.end()
        if match.lastgroup == "skip":
            continue
        token = match.group()
        if token == "`":
            index = _template_end(content, match.start())
            if index is None:
                return ()
            token = "`template`"
        elif match.lastgroup == "symbol" and token in {"'", '"', "/"}:
            return ()
        tokens.append(token)
    return tuple(tokens)


def _literal_pairs(tokens):
    """Return valid endpoint pairs only when all supplied map tokens are literal."""
    pairs = []
    index = 0
    while index < len(tokens):
        if index + 2 >= len(tokens) or tokens[index + 1] != ":":
            return ()
        key, value = tokens[index], tokens[index + 2]
        if not all(len(token) >= 2 and token[0] in {"'", '"'} and token[-1] == token[0]
                   for token in (key, value)):
            return ()
        if "\\" not in key and "\\" not in value:
            endpoint, target = _mapping_key(key[1:-1]), _ipv4(value[1:-1])
            if endpoint is not None and target is not None:
                pairs.append((endpoint, target))
        index += 3
        if index < len(tokens):
            if tokens[index] != ",":
                return ()
            index += 1
    return tuple(pairs)


@lru_cache(maxsize=128)
def _operator_pairs(content):
    """Return cached immutable pairs from narrowly recognized flat JS map bindings."""
    tokens = _script_tokens(content)
    pairs = []
    index = 0
    while index + 3 < len(tokens):
        if (tokens[index] not in {"const", "let", "var"} or tokens[index + 1] not in _MAP_NAMES
                or tokens[index + 2:index + 4] != ("=", "{")
                or (index > 0 and tokens[index - 1] == ".")):
            index += 1
            continue
        end, depth = index + 4, 1
        while end < len(tokens) and depth:
            depth += (tokens[end] == "{") - (tokens[end] == "}")
            end += 1
        if depth:
            break
        if end == len(tokens) or tokens[end] in {";", ",", "}"}:
            pairs.extend(_literal_pairs(tokens[index + 4:end - 1]))
        index = end
    return tuple(pairs)


def _source_name(source):
    """Return an explicit source name from a name or metadata object, else None."""
    name = source.get("name") if isinstance(source, dict) else source
    return name if isinstance(name, str) and name else None


def _server_endpoint(server, port):
    """Return (IPv6, configured port, port consistency), or None for non-IPv6."""
    # A proxy's unbracketed server is an address; its port already has a field.
    address = _ipv6(server)
    if address is not None:
        return address, _port(port), True
    endpoint = _mapping_key(server)
    if endpoint is None:
        return None
    configured_port = _port(port)
    is_consistent = endpoint[1] is None or endpoint[1] == configured_port
    return _ipv6(endpoint[0]), configured_port, is_consistent


def _is_real_proxy(proxy):
    """Return whether a config entry represents a server-backed proxy connection."""
    return (isinstance(proxy, dict) and isinstance(proxy.get("type"), str)
            and bool(proxy["type"]) and proxy["type"].lower() not in _NON_PROXIES
            and isinstance(proxy.get("server"), str) and bool(proxy["server"]))


class IPv4Mapper:
    """Map verified entry literals without guessing DNS, exits or other sources.

    Exact port keys beat wildcards. Explicit JSON overrides an operator on the
    same canonical key. Omitting source never imports another provider's table.
    Mapping is configuration preparation; callers must still curl-test the node
    and treat unmapped IPv6 dependencies as unverifiable rather than dead.
    """

    def __init__(self, explicit_json=""):
        """Validate optional explicit JSON and initialize isolated provider tables."""
        self._explicit = _explicit_table(explicit_json)
        self._sources = {}
        self._conflicts = 0

    @property
    def conflicts(self):
        """Return the number of distinct ambiguous canonical provider keys."""
        return self._conflicts

    def _merge_pairs(self, name, pairs):
        """Merge immutable pairs for one source, permanently excluding conflicts."""
        table = self._sources.setdefault(name, {})
        for endpoint, target in pairs:
            if endpoint not in table:
                table[endpoint] = target
            elif table[endpoint] is not None and table[endpoint] != target:
                table[endpoint] = None
                self._conflicts += 1

    def add_operators(self, items):
        """Read API process lists, falling back to legacy processes; return None."""
        if not isinstance(items, (list, tuple)):
            return
        for item in items:
            name = _source_name(item)
            if name is None or not isinstance(item, dict):
                continue
            processes = item.get("process", item.get("processes"))
            if not isinstance(processes, (list, tuple)):
                continue
            for process in processes:
                if not isinstance(process, dict) or process.get("type") != "Script Operator":
                    continue
                args = process.get("args")
                content = args.get("content") if isinstance(args, dict) else None
                if isinstance(content, str):
                    self._merge_pairs(name, _operator_pairs(content))

    def _lookup(self, address, port, source):
        """Return a known target with port priority and explicit same-key override."""
        table = self._sources.get(_source_name(source), {})
        keys = ((str(address), port), (str(address), None)) if port is not None else ((str(address), None),)
        for key in keys:
            if key in self._explicit:
                return self._explicit[key]
            if key in table:
                # None is an ambiguity tombstone; do not fall back to a wildcard.
                return table[key]
        return None

    def apply(self, config, source=None):
        """Return (deep copy, mapped count, unmapped IPv6 count) for one source."""
        result = copy.deepcopy(config)
        if not isinstance(result, dict) or not isinstance(result.get("proxies"), list):
            return result, 0, 0
        # Break row aliases so each occurrence counts once and other keys stay intact.
        result["proxies"] = [dict(proxy) if isinstance(proxy, dict) else proxy for proxy in result["proxies"]]
        mapped = unmapped = 0
        for proxy in result["proxies"]:
            if not _is_real_proxy(proxy):
                continue
            proxy["ip-version"] = "ipv4"
            endpoint = _server_endpoint(proxy["server"], proxy.get("port"))
            if endpoint is None:
                continue
            address, port, is_consistent = endpoint
            if not is_consistent:
                unmapped += 1
                continue
            target = self._lookup(address, port, source)
            if target is None and address.ipv4_mapped is not None:
                target = str(address.ipv4_mapped)
            if target is None:
                unmapped += 1
            else:
                proxy["server"] = target
                mapped += 1
        return result, mapped, unmapped
