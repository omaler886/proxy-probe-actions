"""Offline IPv4 entry-mapping contracts; no network or proxy kernel needed."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import ipv4_mapping as mapping
from ipv4_mapping import IPv4Mapper


def make_proxy(server="2001:db8::1", port=443, **fields):
    """Return a realistic proxy for the supplied server, port and extra fields."""
    return dict(name="unchanged | V4", type="vless", server=server, port=port,
                uuid="fixture-uuid", servername="example.invalid", **fields)


def make_source(name, content, kind="Script Operator"):
    """Return source metadata containing the supplied operator text and kind."""
    return {"name": name, "process": [{"type": kind, "args": {"content": content}}]}


def make_operator(entries, name="rules", declaration="const"):
    """Return a flat literal JavaScript map from the supplied mapping entries."""
    return f"{declaration} {name} = {json.dumps(entries)};"


class ExplicitMappingTests(unittest.TestCase):
    """Explicit configuration must validate strictly without revealing inputs."""

    def test_empty_default_is_supported(self):
        """The default mapper preserves unknown IPv6 and counts it once."""
        result, mapped, unmapped = IPv4Mapper().apply({"proxies": [make_proxy()]})
        self.assertEqual((mapped, unmapped), (0, 1))
        self.assertEqual(result["proxies"][0]["server"], "2001:db8::1")

    def test_explicit_ipv4_target_preserves_all_other_fields(self):
        """A known entry changes only server and the required address policy."""
        proxy = make_proxy(**{"reality-opts": {"public-key": "fixture-key"}, "sni": "keep.invalid"})
        result, mapped, unmapped = IPv4Mapper('{"2001:db8::1":"192.0.2.1"}').apply({"proxies": [proxy]})
        expected = dict(proxy, server="192.0.2.1", **{"ip-version": "ipv4"})
        self.assertEqual(result["proxies"], [expected])
        self.assertEqual((mapped, unmapped), (1, 0))

    def test_strict_invalid_json_is_sanitized(self):
        """Invalid types, endpoints and JSON raise a fixed input-free error."""
        invalid = [None, 7, {}, " ", "null", "[]", "true", '{"credential-marker":',
                   '{"2001:db8::1":null}', '{"2001:db8::1":123}',
                   '{"2001:db8::1":{}}', '{"example.invalid":"192.0.2.1"}',
                   '{"192.0.2.1":"192.0.2.2"}', '{"2001:db8::1":"example.invalid"}',
                   '{"2001:db8::1":"2001:db8::2"}', '{"2001:db8::1":"999.0.0.1"}',
                   '{"[2001:db8::1]:0":"192.0.2.1"}',
                   '{"[2001:db8::1]:65536":"192.0.2.1"}',
                   '{"fe80::1%eth0":"192.0.2.1"}',
                   '{"2001:db8::1":"192.0.2.1",}',
                   '{"2001:db8::1":"192.0.2.1","bad":NaN}']
        for value in invalid:
            with self.subTest(category=type(value).__name__):
                with self.assertRaises(ValueError) as raised:
                    IPv4Mapper(value)
                self.assertEqual(str(raised.exception), "ipv4_mapping_invalid")
                self.assertIsNone(raised.exception.__cause__)
                self.assertTrue(raised.exception.__suppress_context__)

    def test_conflicting_canonical_explicit_keys_are_rejected(self):
        """Equivalent IPv6 spellings cannot assign conflicting global targets."""
        pairs = [("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
                 ("[2001:DB8::1]:00443", "2001:db8::1:443"),
                 ("2001:db8::1", "2001:db8::1")]
        for first, second in pairs:
            with self.subTest(first=first):
                text = '{"%s":"192.0.2.1","%s":"192.0.2.2"}' % (first, second)
                with self.assertRaisesRegex(ValueError, "^ipv4_mapping_invalid$"):
                    IPv4Mapper(text)

    def test_equivalent_explicit_entries_with_same_target_are_valid(self):
        """Repeated canonical keys with identical targets are harmless."""
        mapper = IPv4Mapper('{"2001:DB8::1":"192.0.2.1","2001:db8:0:0:0:0:0:1":"192.0.2.1"}')
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]})[1:], (1, 0))

    def test_private_ipv4_targets_are_valid(self):
        """Legitimate private and fixture IPv4 entries are not blocked."""
        for target in ("127.0.0.1", "10.0.0.1", "192.0.2.1"):
            mapper = IPv4Mapper(json.dumps({"2001:db8::1": target}))
            self.assertEqual(mapper.apply({"proxies": [make_proxy()]})[0]["proxies"][0]["server"], target)


class EndpointTests(unittest.TestCase):
    """Endpoint matching follows explicit, canonical and legacy port rules."""

    def test_exact_port_beats_wildcard(self):
        """An exact mapping wins independently of map insertion order."""
        mapper = IPv4Mapper(json.dumps({"2001:db8::1": "192.0.2.1", "[2001:DB8::1]:443": "192.0.2.2"}))
        config = {"proxies": [make_proxy(port=443), make_proxy(port=8443)]}
        result, mapped, unmapped = mapper.apply(config)
        self.assertEqual([proxy["server"] for proxy in result["proxies"]], ["192.0.2.2", "192.0.2.1"])
        self.assertEqual((mapped, unmapped), (2, 0))

    def test_legacy_port_keys_take_precedence_over_whole_literal(self):
        """A valid IPv6 prefix plus decimal suffix is a legacy port key."""
        mapper = IPv4Mapper('{"2001:db8::1:443":"192.0.2.2"}')
        result, mapped, unmapped = mapper.apply({"proxies": [make_proxy(), make_proxy(port=8443)]})
        self.assertEqual(result["proxies"][0]["server"], "192.0.2.2")
        self.assertEqual((mapped, unmapped), (1, 1))

    def test_legacy_triple_colon_key(self):
        """A compressed wildcard address can carry a historical port suffix."""
        mapper = IPv4Mapper('{"2001:db8:1:::50025":"192.0.2.5"}')
        result, mapped, unmapped = mapper.apply({"proxies": [make_proxy("2001:db8:1::", 50025)]})
        self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), ("192.0.2.5", 1, 0))

    def test_whole_ipv6_and_string_ports_are_normalized(self):
        """Case, compression and numeric port spellings compare canonically."""
        mapper = IPv4Mapper('{"[2001:DB8::ABCD]:00443":"192.0.2.8"}')
        result, mapped, unmapped = mapper.apply({"proxies": [make_proxy("2001:0db8:0:0:0:0:0:abcd", "443")]})
        self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), ("192.0.2.8", 1, 0))
        self.assertEqual(result["proxies"][0]["port"], "443")

    def test_bracketed_server_endpoint_rejects_mismatched_separate_port(self):
        """Conflicting endpoint ports remain IPv6 and count as unverifiable."""
        mapper = IPv4Mapper('{"[2001:db8::1]:443":"192.0.2.4"}')
        config = {"proxies": [make_proxy("[2001:db8::1]:443", 8443)]}
        result, mapped, unmapped = mapper.apply(config)
        self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), ("[2001:db8::1]:443", 0, 1))
        self.assertEqual(result["proxies"][0]["port"], 8443)
        self.assertEqual(config["proxies"][0]["server"], "[2001:db8::1]:443")

    def test_bracketed_server_endpoint_accepts_only_equal_normalized_ports(self):
        """Equal numeric port spellings can map without rewriting either field."""
        mapper = IPv4Mapper('{"[2001:db8::1]:443":"192.0.2.4"}')
        for port in (443, "443", "00443"):
            with self.subTest(port=port):
                result, mapped, unmapped = mapper.apply({"proxies": [make_proxy("[2001:db8::1]:00443", port)]})
                self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), ("192.0.2.4", 1, 0))
                self.assertEqual(result["proxies"][0]["port"], port)

    def test_embedded_port_mismatch_cannot_use_any_mapping_or_ipv4_mapped_fallback(self):
        """Exact, wildcard and IPv4-mapped shortcuts cannot bypass port checks."""
        entries = {"[2001:db8::1]:443": "192.0.2.4", "[2001:db8::1]:8443": "192.0.2.5",
                   "2001:db8::1": "192.0.2.6", "2001:db8:1::": "192.0.2.7"}
        mapper = IPv4Mapper(json.dumps(entries))
        for server in ("[2001:db8::1]:443", "2001:db8:1:::443", "[::ffff:192.0.2.8]:443"):
            for port in (8443, None, False, 0, "invalid"):
                with self.subTest(server=server, port=port):
                    result, mapped, unmapped = mapper.apply({"proxies": [make_proxy(server, port)]})
                    self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), (server, 0, 1))
                    self.assertEqual(result["proxies"][0]["port"], port)

    def test_missing_separate_port_does_not_authorize_embedded_port(self):
        """An embedded port alone cannot prove a missing proxy port agrees."""
        proxy = make_proxy("[2001:db8::1]:443")
        proxy.pop("port")
        result, mapped, unmapped = IPv4Mapper('{"[2001:db8::1]:443":"192.0.2.4"}').apply({"proxies": [proxy]})
        self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), (proxy["server"], 0, 1))
        self.assertNotIn("port", result["proxies"][0])

    def test_bracketed_whole_literal_is_a_wildcard(self):
        """Brackets also disambiguate a complete IPv6 address with no port."""
        mapper = IPv4Mapper('{"[2001:db8::1:443]":"192.0.2.9"}')
        result, mapped, unmapped = mapper.apply({"proxies": [make_proxy("2001:db8::1:443")]})
        self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), ("192.0.2.9", 1, 0))

    def test_ipv4_mapped_ipv6_uses_its_exact_embedded_address(self):
        """IPv4-mapped literals require no inferred lookup or DNS."""
        config = {"proxies": [make_proxy("::ffff:192.0.2.6"), make_proxy("::FFFF:C000:0207")]}
        result, mapped, unmapped = IPv4Mapper().apply(config)
        self.assertEqual([proxy["server"] for proxy in result["proxies"]], ["192.0.2.6", "192.0.2.7"])
        self.assertEqual((mapped, unmapped), (2, 0))

    def test_generic_ipv6_and_hostname_are_never_inferred(self):
        """Only exact mapped representations convert automatically."""
        servers = ["2001:db8::c000:201", "64:ff9b::192.0.2.1", "2002:c000:0201::", "entry.example.invalid"]
        result, mapped, unmapped = IPv4Mapper().apply({"proxies": [make_proxy(server) for server in servers]})
        self.assertEqual([proxy["server"] for proxy in result["proxies"]], servers)
        self.assertEqual((mapped, unmapped), (0, 3))


class OperatorTests(unittest.TestCase):
    """Only flat, literal, provider-scoped tables contribute entry mappings."""

    def test_process_is_primary_when_both_metadata_fields_exist(self):
        """The actual API process list wins without merging compatibility data."""
        item = make_source("alpha", make_operator({"2001:db8::1": "192.0.2.1"}))
        item["processes"] = make_source("alpha", make_operator({"2001:db8::1": "192.0.2.2"}))["process"]
        mapper = IPv4Mapper()
        mapper.add_operators([item])
        result, mapped, unmapped = mapper.apply({"proxies": [make_proxy()]}, "alpha")
        self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), ("192.0.2.1", 1, 0))
        self.assertEqual(mapper.conflicts, 0)

    def test_present_empty_or_invalid_process_never_uses_legacy_processes(self):
        """An authoritative empty or malformed process cannot activate stale maps."""
        legacy = make_source("alpha", make_operator({"2001:db8::1": "192.0.2.1"}))["process"]
        for processes in ([], None, {}, "invalid"):
            with self.subTest(processes=processes):
                mapper = IPv4Mapper()
                mapper.add_operators([{"name": "alpha", "process": processes, "processes": legacy}])
                self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (0, 1))

    def test_legacy_processes_is_supported_only_without_process(self):
        """The originally contracted processes field remains a compatibility path."""
        item = make_source("alpha", make_operator({"2001:db8::1": "192.0.2.1"}))
        item["processes"] = item.pop("process")
        mapper = IPv4Mapper()
        mapper.add_operators([item])
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (1, 0))

    def test_supported_declaration_and_table_aliases(self):
        """All documented declaration and table names are recognized."""
        for declaration in ("const", "let", "var"):
            for name in ("rules", "v6ToV4", "V6_TO_V4"):
                with self.subTest(declaration=declaration, name=name):
                    mapper = IPv4Mapper()
                    mapper.add_operators([make_source("alpha", make_operator({"2001:db8::1": "192.0.2.1"}, name, declaration))])
                    self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (1, 0))

    def test_source_tables_are_isolated(self):
        """The same IPv6 entry may legitimately map differently by source."""
        mapper = IPv4Mapper()
        mapper.add_operators([make_source(name, make_operator({"2001:db8::1": target}))
                              for name, target in (("alpha", "192.0.2.1"), ("beta", "192.0.2.2"))])
        for source, target in (("alpha", "192.0.2.1"), ("beta", "192.0.2.2")):
            self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, source)[0]["proxies"][0]["server"], target)
        for source in (None, "unknown"):
            self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, source)[1:], (0, 1))
        self.assertEqual(mapper.conflicts, 0)

    def test_explicit_overlay_wins_for_same_key(self):
        """Global explicit configuration overrides the same provider key."""
        mapper = IPv4Mapper('{"2001:db8::1":"192.0.2.9"}')
        mapper.add_operators([make_source("alpha", make_operator({"2001:db8::1": "192.0.2.1"}))])
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[0]["proxies"][0]["server"], "192.0.2.9")

    def test_port_specific_source_mapping_beats_global_wildcard(self):
        """Port specificity applies before the same-key explicit overlay."""
        mapper = IPv4Mapper('{"2001:db8::1":"192.0.2.9"}')
        mapper.add_operators([make_source("alpha", make_operator({"[2001:db8::1]:443": "192.0.2.1"}))])
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[0]["proxies"][0]["server"], "192.0.2.1")

    def test_conflicting_operator_entries_are_excluded_stably(self):
        """Conflicts remain unusable after further repeated metadata imports."""
        mapper = IPv4Mapper()
        first = make_source("alpha", make_operator({"2001:DB8::1": "192.0.2.1"}))
        second = make_source("alpha", make_operator({"2001:db8:0:0:0:0:0:1": "192.0.2.2"}))
        mapper.add_operators([first, second, first])
        mapper.add_operators([second])
        self.assertEqual(mapper.conflicts, 1)
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (0, 1))

    def test_conflicting_exact_key_cannot_fall_back_to_wildcard(self):
        """An ambiguous exact entry must not silently use a broader entry."""
        mapper = IPv4Mapper()
        contents = ['const rules={"2001:db8::1":"192.0.2.8","[2001:db8::1]:443":"192.0.2.1"};',
                    'let rules={"2001:db8::1:443":"192.0.2.2"};']
        mapper.add_operators([make_source("alpha", content) for content in contents])
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (0, 1))

    def test_explicit_key_can_resolve_operator_ambiguity(self):
        """A verified explicit target can override an ambiguous same-key table."""
        mapper = IPv4Mapper('{"2001:db8::1":"192.0.2.9"}')
        mapper.add_operators([make_source("alpha", 'const rules={"2001:db8::1":"192.0.2.1","2001:db8::1":"192.0.2.2"};')])
        self.assertEqual(mapper.conflicts, 1)
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (1, 0))

    def test_comments_and_quoted_script_text_do_not_create_maps(self):
        """Declaration-looking text inside comments and literals is inert."""
        content = """
// const rules = {"2001:db8::1":"192.0.2.1"};
/* let v6ToV4 = {'2001:db8::1':'192.0.2.2'}; */
const quoted = 'const rules = {"2001:db8::1":"192.0.2.3"};';
const template = `const rules = {"2001:db8::1":"192.0.2.4"};`;
const expression = /const rules = {"2001:db8::1":"192.0.2.5"};/;
"""
        mapper = IPv4Mapper()
        mapper.add_operators([make_source("alpha", content)])
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (0, 1))

    def test_nested_template_contents_never_create_operator_mappings(self):
        """Nested template strings and their interpolation bodies stay opaque."""
        contents = [
            'const x = `outer ${`inner`} const rules={"2001:db8::1":"192.0.2.1"};`;',
            'const x = `outer ${`const rules={"2001:db8::1":"192.0.2.1"};`} tail`;',
            'const x = `outer ${`middle ${`const rules={"2001:db8::1":"192.0.2.1"};`}`} tail`;',
            'const x = `outer ${`middle ${`inner`}`} const rules={"2001:db8::1":"192.0.2.1"};`;',
            'const x = `outer ${(() => {const rules={"2001:db8::1":"192.0.2.1"}; return `inner`;})()} tail`;',
        ]
        for content in contents:
            with self.subTest(content=content):
                mapper = IPv4Mapper()
                with mock.patch("builtins.eval", side_effect=AssertionError("no evaluation")):
                    mapper.add_operators([make_source("alpha", content)])
                self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (0, 1))

    def test_real_maps_survive_templates_before_and_after_the_declaration(self):
        """Ordinary and nested metadata templates cannot hide genuine literal maps."""
        templates = [
            'const label = `ordinary ${proxy.name}`;',
            'const label = `outer ${`inner ${proxy.name}`} tail`;',
            'const label = `outer ${({nested: {value: "}"}}).nested.value} tail`;',
            'const label = `outer ${"`" + "}"} tail`;',
            'const label = `outer ${/`[}]/.test("`")} tail`;',
        ]
        real_map = make_operator({"2001:db8::1": "192.0.2.9"})
        for template in templates:
            for content in (template + real_map, real_map + template):
                with self.subTest(content=content):
                    mapper = IPv4Mapper()
                    mapper.add_operators([make_source("alpha", content)])
                    result, mapped, unmapped = mapper.apply({"proxies": [make_proxy()]}, "alpha")
                    self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), ("192.0.2.9", 1, 0))

    def test_real_map_ignores_a_conflicting_fake_map_inside_nested_template(self):
        """Opaque fake rules cannot change a real mapping or its conflict count."""
        fake = 'const x = `outer ${`const rules={"2001:db8::1":"192.0.2.1"};`} tail`;'
        real_map = make_operator({"2001:db8::1": "192.0.2.9"})
        for content in (fake + real_map, real_map + fake):
            with self.subTest(content=content):
                mapper = IPv4Mapper()
                mapper.add_operators([make_source("alpha", content)])
                result, mapped, unmapped = mapper.apply({"proxies": [make_proxy()]}, "alpha")
                self.assertEqual((result["proxies"][0]["server"], mapped, unmapped), ("192.0.2.9", 1, 0))
                self.assertEqual(mapper.conflicts, 0)

    def test_literal_map_with_comments_trailing_comma_and_scope(self):
        """Whitespace and comments are allowed around genuine literal pairs."""
        content = """
function operator(proxies) {
 const /* table */ rules = {
  '2001:DB8::1': /* target */ '192.0.2.1', // retain this literal
 };
 return proxies;
}
"""
        mapper = IPv4Mapper()
        mapper.add_operators([make_source("alpha", content)])
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (1, 0))

    def test_nonliteral_maps_and_operations_are_ignored_without_eval(self):
        """Executable, nested, computed and URL inputs cannot invent targets."""
        contents = ["https://example.invalid/operator.js",
                    'const another={"2001:db8::1":"192.0.2.1"};',
                    'const rules=Object.freeze({"2001:db8::1":"192.0.2.1"});',
                    'const rules={"2001:db8::1":{target:"192.0.2.1"}};',
                    'const rules={"2001:db8::1":"192.0.2.1",...globalThis.other};',
                    'const rules={["2001:db8::1"]:"192.0.2.1"};',
                    'const rules={"2001:db8::1":globalThis.noExecute()};',
                    'rules["2001:db8::1"]="192.0.2.1";',
                    'const rules={"2001:db8::1":"192.0.2."+"1"};']
        for content in contents:
            with self.subTest(content=content):
                mapper = IPv4Mapper()
                with mock.patch("builtins.eval", side_effect=AssertionError("no evaluation")):
                    mapper.add_operators([make_source("alpha", content)])
                self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "alpha")[1:], (0, 1))

    def test_only_valid_literal_pairs_and_operator_type_are_used(self):
        """Bad endpoints, wrong process types and malformed metadata are inert."""
        mapper = IPv4Mapper()
        content = make_operator({"entry.invalid": "192.0.2.1", "2001:db8::1": "v4.invalid", "2001:db8::2": "192.0.2.2"})
        metadata = [None, {}, {"name": "alpha", "processes": None},
                    {"name": "alpha", "processes": [None, {"type": "Script Operator", "args": None}]},
                    make_source("alpha", make_operator({"2001:db8::1": "192.0.2.1"}), "Other Operator"),
                    make_source("alpha", content), make_source("", content)]
        before = copy.deepcopy(metadata)
        mapper.add_operators(metadata)
        self.assertEqual(metadata, before)
        self.assertEqual(mapper.apply({"proxies": [make_proxy(), make_proxy("2001:db8::2")]}, "alpha")[1:], (1, 1))

    def test_parsed_tables_are_cached_and_isolated(self):
        """Repeated scripts reuse immutable parse results across source imports."""
        mapping._operator_pairs.cache_clear()
        content = make_operator({"2001:db8::1": "192.0.2.1"})
        mapper = IPv4Mapper()
        mapper.add_operators([make_source("alpha", content), make_source("beta", content)])
        self.assertEqual(mapping._operator_pairs.cache_info().misses, 1)
        self.assertEqual(mapping._operator_pairs.cache_info().hits, 1)
        mapper.add_operators([make_source("alpha", make_operator({"2001:db8::1": "192.0.2.2"}))])
        self.assertEqual(mapper.apply({"proxies": [make_proxy()]}, "beta")[1:], (1, 0))


class CopyAndPolicyTests(unittest.TestCase):
    """Mapping never changes caller data, credentials, names or alias counts."""

    def test_deep_copy_and_idempotence(self):
        """Both mapped and unmapped configurations remain independent copies."""
        config = {"proxies": [make_proxy(**{"reality-opts": {"short-id": ["fixture"]}})], "dns": {"nameserver": ["keep.invalid"]}}
        original = copy.deepcopy(config)
        mapper = IPv4Mapper('{"2001:db8::1":"192.0.2.1"}')
        result, mapped, unmapped = mapper.apply(config)
        self.assertEqual(config, original)
        self.assertIsNot(result["dns"], config["dns"])
        result["proxies"][0]["reality-opts"]["short-id"].append("independent")
        self.assertEqual(config, original)
        second, second_mapped, second_unmapped = mapper.apply(result)
        self.assertEqual(second, result)
        self.assertEqual((mapped, unmapped, second_mapped, second_unmapped), (1, 0, 0, 0))

    def test_repeated_yaml_aliases_are_counted_per_proxy(self):
        """Repeated dictionary aliases each receive one mapping result."""
        proxy = make_proxy()
        config = {"proxies": [proxy, proxy], "untouched": proxy}
        mapper = IPv4Mapper('{"2001:db8::1":"192.0.2.1"}')
        result, mapped, unmapped = mapper.apply(config)
        self.assertEqual((mapped, unmapped), (2, 0))
        self.assertEqual(result["untouched"], proxy)
        self.assertEqual(proxy["server"], "2001:db8::1")

    def test_only_real_proxies_get_ipv4_policy(self):
        """Domains and IPv4 receive policy while builtin and invalid rows stay."""
        untouched = [{"name": "DIRECT", "type": "direct"}, {"type": "reject", "server": "2001:db8::1"},
                     {"name": "selector", "type": "select", "server": "keep.invalid"}, {}, None, "DIRECT"]
        config = {"proxies": [make_proxy("entry.invalid"), make_proxy("192.0.2.1"), make_proxy(), *untouched]}
        result, mapped, unmapped = IPv4Mapper().apply(config)
        self.assertEqual([proxy["ip-version"] for proxy in result["proxies"][:3]], ["ipv4"] * 3)
        self.assertEqual(result["proxies"][3:], untouched)
        self.assertEqual((mapped, unmapped), (0, 1))

    def test_existing_ipv6_policy_is_replaced(self):
        """The IPv4-only probe must not retain a real proxy's IPv6 policy."""
        proxy = make_proxy("entry.invalid", **{"ip-version": "ipv6"})
        self.assertEqual(IPv4Mapper().apply({"proxies": [proxy]})[0]["proxies"][0]["ip-version"], "ipv4")
        self.assertEqual(proxy["ip-version"], "ipv6")

    def test_empty_or_malformed_config_is_copied_without_failure(self):
        """Missing or malformed proxy lists produce an unchanged zero result."""
        for config in (None, [], {}, {"proxies": None}, {"proxies": {}}, {"proxies": []}):
            with self.subTest(config=config):
                result, mapped, unmapped = IPv4Mapper().apply(config)
                self.assertEqual((result, mapped, unmapped), (config, 0, 0))


if __name__ == "__main__":
    unittest.main()
