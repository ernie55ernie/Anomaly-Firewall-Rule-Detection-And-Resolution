# Firewall Rule Anomaly Resolver for Ryu restfull firewall 
# https://github.com/osrg/ryu/blob/master/ryu/app/rest_firewall.py
import ctypes
import itertools
import logging
import os
import tempfile
from pathlib import Path

from netaddr import IPSet, IPRange, IPNetwork, IPGlob, IPAddress
from netaddr import AddrFormatError, valid_ipv4, valid_glob, glob_to_cidrs
import networkx as nx

from utils import hierarchy_pos

DEFAULT_RULE_TREE_PATH = Path('img/firewall_rule_tree.png')
DEFAULT_MERGED_TREE_PATH = Path('img/merged_tree.png')

STRING_TYPE = ctypes.c_wchar_p
# The default of an argument whose absence means something, so that an
# explicit None still reaches validation and is rejected.
NOT_GIVEN = object()

class RuleParser():
	
	def __init__(self):
		self.rules = []

	def parse_file(self, file_name):
		pass

class SimpleRuleParser(RuleParser):

	def __init__(self, file_name):
		super(SimpleRuleParser, self).__init__()
		self.parse_file(file_name)

	def parse_file(self, file_name):
		with open(file_name, 'r', encoding='utf-8') as f:
			for line_number, raw_line in enumerate(f, start=1):
				line = raw_line.strip()
				if not line or line.startswith('#'):
					continue
				if '.' not in line or '<' not in line or '>' not in line:
					raise ValueError(
						'Invalid rule format on line %d: %s' % (line_number, raw_line.rstrip())
					)
				priority = line[:line.find('.')].strip()
				if not (priority.isascii() and priority.isdecimal()):
					raise ValueError(
						'Invalid priority on line %d: %s' % (line_number, raw_line.rstrip())
					)
				priority = int(priority)
				rule_start = line.find('<')
				rule_end = line.find('>')
				rule_string = line[rule_start + 1:rule_end]
				# Strip around each field only. Whitespace inside a field is left in
				# place so it is rejected rather than joining two tokens into one.
				fields = [field.strip() for field in rule_string.split(',')]
				if len(fields) != 7:
					raise ValueError(
						'Expected 7 rule fields on line %d, got %d: %s'
						% (line_number, len(fields), raw_line.rstrip())
					)
				try:
					# The file has no Ethernet type, and its addresses are IPv4.
					# ICMPv6 alone decides the family, since it runs over IPv6
					# only: without addresses the line is an IPv6 rule, and with
					# an IPv4 address Rule() reports the conflict.
					nw_proto = Rule._sanity_check(fields[1], field = 'nw_proto')
					rule = Rule(priority = priority,
						dl_type = 'IPv6' if nw_proto == 'ICMPv6' else 'IPv4',
						direction = fields[0],
						nw_proto = fields[1],
						nw_src = fields[2],
						nw_dst = fields[4],
						tp_src = fields[3],
						tp_dst = fields[5],
						actions = fields[6])
				except ValueError as exc:
					raise ValueError(
						'%s on line %d: %s' % (exc, line_number, raw_line.rstrip())
					) from exc
				self.rules.append(rule)

class Rule(ctypes.Structure):
	# https://osrg.github.io/ryu-book/en/html/rest_firewall.html#id10
	# https://www.opennetworking.org/wp-content/uploads/2014/10/openflow-spec-v1.3.0.pdf
	_fields_ = [('switch', STRING_TYPE),
	 			 # REST_SWITCHID, [ 'all' | Switch ID ]
				('vlan', STRING_TYPE),
				 # REST_VLANID, [ 'all' | VLAN ID ]
				('priority', ctypes.c_int),
				 # REST_PRIORITY, [ 0 - 65535 ]
				('in_port', STRING_TYPE),
				 # REST_IN_PORT, [ 0 - 65535 ]
				('dl_src', STRING_TYPE),
				 # REST_SRC_MAC, '<xx:xx:xx:xx:xx:xx>'
				('dl_dst', STRING_TYPE),
				 # REST_DST_MAC, '<xx:xx:xx:xx:xx:xx>'
				('dl_type', STRING_TYPE),
				 # REST_DL_TYPE, [ 'ARP' | 'IPv4' | 'IPv6' ]
				('nw_src', STRING_TYPE),
				 # REST_SRC_IP, '<xxx.xxx.xxx.xxx/xx>'
				('nw_dst', STRING_TYPE),
				 # REST_DST_IP, '<xxx.xxx.xxx.xxx/xx>'
				('ipv6_src', STRING_TYPE),
				 # REST_SRC_IPV6, '<xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx/xx>'
				('ipv6_dst', STRING_TYPE),
				 # REST_DST_IPV6, '<xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx/xx>'
				('nw_proto', STRING_TYPE),
				 # REST_NW_PROTO, [ 'TCP' | 'UDP' | 'ICMP' | 'ICMPv6' ]
				('tp_src', STRING_TYPE),
				 # REST_TP_SRC, [ 0 - 65535 ]
				('tp_dst', STRING_TYPE),
				 # REST_TP_DST, [ 0 - 65535 ]
				('direction', STRING_TYPE),
				 # [ 'IN' | 'OUT' ]
				('actions', STRING_TYPE)
				 # REST_ACTION, [ 'ALLOW' | 'DENY' ]
				]
	# Bookkeeping for resolve_anomalies, which sets these on the pieces it
	# cuts and drops them once it has set their actions. They aren't ctypes
	# fields, so set_fields() doesn't copy them. _origins holds the indexes,
	# in the list resolve_anomalies was given, of original rules containing
	# the piece: all of them once complete_origins() has run. Pieces share
	# these frozensets, so they are replaced, never changed in place.
	# _has_inner is whether another piece lies inside this one.
	_origins = frozenset()
	_has_inner = False

	def __init__(self, switch = 'all', vlan = 'all', priority = 0, \
		in_port = '*', dl_src = '*', dl_dst = '*', \
		dl_type = 'IPv4', nw_src = '*', nw_dst = '*', ipv6_src = '*', \
		ipv6_dst = '*', nw_proto = NOT_GIVEN, tp_src = '0-65535', \
		tp_dst = '*', direction = 'IN', actions = 'DENY', id = 0, rule_id=0):

		priority = Rule._sanity_check(priority, field = 'priority')
		in_port = Rule._sanity_check(in_port, field = 'port')
		dl_src = Rule._sanity_check(dl_src, field = 'mac')
		dl_dst = Rule._sanity_check(dl_dst, field = 'mac')
		dl_type = Rule._sanity_check(dl_type, field = 'dl_type')
		ipv6_src = Rule._sanity_check(ipv6_src, field = 'ipv6')
		ipv6_dst = Rule._sanity_check(ipv6_dst, field = 'ipv6')
		nw_src = Rule._sanity_check(nw_src, field = 'ipv4')
		nw_dst = Rule._sanity_check(nw_dst, field = 'ipv4')
		# ARP packets carry no IP protocol, so an omitted nw_proto is '*' for
		# an ARP rule and TCP for any other. '*' or ANY, the protocol not
		# constraining the rule, fits ARP rules only; None is an error.
		if nw_proto is NOT_GIVEN:
			nw_proto = '*' if dl_type == 'ARP' else 'TCP'
		else:
			given, nw_proto = nw_proto, Rule._sanity_check(nw_proto, field = 'nw_proto')
			if nw_proto == '*' and dl_type != 'ARP':
				raise ValueError('Invalid protocol value %r: only an ARP rule has no protocol'
					% (given,))
		# Errors about ports quote them as given: '080' rather than '80'.
		ports_given = {'tp_src': tp_src, 'tp_dst': tp_dst}
		tp_src = Rule._sanity_check(tp_src, field = 'port')
		tp_dst = Rule._sanity_check(tp_dst, field = 'port')
		direction = Rule._sanity_check(direction, field = 'direction')
		actions = Rule._sanity_check(actions, field = 'action')
		# IPv4 addresses and ICMP only match IPv4 packets, and IPv6 addresses
		# and ICMPv6 only IPv6 packets, so a rule that mixes them, or whose
		# dl_type is another family, matches nothing. A mix is reported as
		# such, since no dl_type would fix it. dl_type defaults to IPv4, so an
		# IPv6 address or ICMPv6 needs dl_type='IPv6'.
		# 'side' rather than 'direction', which is this rule's IN or OUT.
		addresses = [(family, side, field, value) for family, side, field, value in [
			('IPv4', 'source', 'nw_src', nw_src), ('IPv4', 'destination', 'nw_dst', nw_dst),
			('IPv6', 'source', 'ipv6_src', ipv6_src), ('IPv6', 'destination', 'ipv6_dst', ipv6_dst)]
			if value != '*']
		protocol_family = {'ICMP': 'IPv4', 'ICMPv6': 'IPv6'}.get(nw_proto)
		for family, side, field, value in addresses:
			if protocol_family and family != protocol_family:
				raise ValueError("%s rule can't contain the %s %s address %r"
					% (nw_proto, family, side, value))
		if len(set(family for family, _, _, _ in addresses)) > 1:
			raise ValueError("A rule can't contain both IPv4 and IPv6 addresses: %s" % ', '.join(
				'%s %r' % (field, value) for _, _, field, value in addresses))
		for family, _, field, value in addresses:
			if dl_type != family:
				raise ValueError('%s %r needs dl_type %s, not %s' % (field, value, family, dl_type))
		if protocol_family and dl_type != protocol_family:
			raise ValueError('nw_proto %s needs dl_type %s, not %s' % (nw_proto, protocol_family, dl_type))
		# ARP packets carry no IP protocol, so an ARP rule has none. And in
		# this rule model tp_src and tp_dst are TCP and UDP transport ports:
		# they don't apply to ICMP, ICMPv6 or ARP, and ICMP type and code
		# aren't represented through them. A specific port on such a rule is
		# rejected because the field doesn't apply, not because the rule
		# would match nothing; '*', ANY and 0-65535 don't constrain it.
		if dl_type == 'ARP' and nw_proto != '*':
			raise ValueError("An ARP rule can't have an IP protocol: nw_proto %s" % (nw_proto,))
		if nw_proto not in ('TCP', 'UDP'):
			for field, value in [('tp_src', tp_src), ('tp_dst', tp_dst)]:
				if value != '*':
					raise ValueError("An %s rule can't have ports: %s %r"
						% ('ARP' if dl_type == 'ARP' else nw_proto, field, ports_given[field]))

		super(Rule, self).__init__(switch, vlan, priority, in_port, \
			dl_src, dl_dst, dl_type, nw_src, nw_dst, ipv6_src, ipv6_dst, \
			nw_proto, tp_src, tp_dst, \
			direction, actions)

	def _sanity_check(value, field):
		# A value that doesn't parse raises ValueError. Falling back to a default
		# would silently widen a rule, e.g. a typo'd address becoming ANY.
		if field == 'priority':
			if isinstance(value, int) and not isinstance(value, bool) and \
				0 <= value < 65536:
				return value
			raise ValueError('Invalid priority %r' % (value,))

		error = 'Invalid %s value %r' % (
			{'ipv4': 'IPv4', 'ipv6': 'IPv6', 'mac': 'MAC', 'nw_proto': 'protocol'}.get(field, field),
			value)
		# Non-ASCII digits and letters would otherwise pass isdecimal() or map
		# onto keywords through upper(), such as a dotless i in 'ın'.
		if not isinstance(value, str) or not value.isascii() or \
			any(character.isspace() for character in value):
			raise ValueError(error)
		upper_value = value.upper()
		wildcard = upper_value in ['ANY', '*']

		if field == 'port':
			if wildcard:
				return '*'
			try:
				low, high = Rule.range_bounds('port', value)
			except ValueError:
				raise ValueError(error) from None
			if (low, high) == (0, 65535):
				return '*'
			return Rule.portrange2str(range(low, high + 1))

		if field == 'dl_type':
			dl_types = {name.upper(): name for name in ['ARP', 'IPv4', 'IPv6']}
			if upper_value in dl_types:
				return dl_types[upper_value]
			raise ValueError(error)

		if field == 'ipv4':
			if wildcard:
				return '*'
			if value.count('-') == 1:
				first, last = value.split('-')
				if last.isdecimal() and '.' in first:
					last = first[:first.rindex('.') + 1] + last
				if valid_ipv4(first) and valid_ipv4(last) and \
					IPAddress(first) <= IPAddress(last):
					return first + '-' + last
			if '/' in value:
				# Only a prefix length, on the network address itself. Mask
				# notation is ambiguous (/0.0.0.0 would mean any address), and host
				# bits usually mean a typo, like /2 for /32, that widens the rule.
				address, _, prefix = value.partition('/')
				if valid_ipv4(address) and prefix.isdecimal() and int(prefix) <= 32:
					network = IPNetwork('%s/%d' % (address, int(prefix)))
					if network.ip == network.network:
						return address if network.prefixlen == 32 else str(network.cidr)
				raise ValueError(error)
			try:
				if valid_glob(value):
					cidrs = glob_to_cidrs(value)
					if len(cidrs) > 1:
						# A glob such as 10.0.1-2.* covers several CIDR blocks.
						glob = IPGlob(value)
						return '%s-%s' % (glob[0], glob[-1])
					if cidrs[0].prefixlen == 32:
						return str(cidrs[0].ip)
					return str(cidrs[0])
			except (AddrFormatError, ValueError):
				pass
			raise ValueError(error)

		if field == 'mac':
			# Six pairs of hex digits, as Ryu takes them, in lower case so that
			# one address has one spelling.
			if wildcard:
				return '*'
			octets = value.lower().split(':')
			if len(octets) == 6 and all(len(octet) == 2 and
				set(octet) <= set('0123456789abcdef') for octet in octets):
				return ':'.join(octets)
			raise ValueError(error)

		if field == 'ipv6':
			# An address, a range or a CIDR block on its network address, as for
			# IPv4, written in netaddr's compressed form. netaddr drops a zone
			# such as '%eth0', which a rule can't match, so it is rejected.
			if wildcard:
				return '*'
			if '%' in value:
				raise ValueError(error)
			try:
				if value.count('-') == 1:
					first, last = (IPAddress(address, 6) for address in value.split('-'))
					if first <= last:
						return str(first) if first == last else '%s-%s' % (first, last)
				elif '/' in value:
					address, _, prefix = value.partition('/')
					if prefix.isdecimal() and int(prefix) <= 128:
						network = IPNetwork('%s/%d' % (IPAddress(address, 6), int(prefix)))
						if network.ip == network.network:
							return str(network.ip) if network.prefixlen == 128 else str(network.cidr)
				else:
					return str(IPAddress(value, 6))
			except (AddrFormatError, ValueError):
				pass
			raise ValueError(error)

		if field == 'nw_proto':
			# '*' or ANY: the protocol doesn't constrain the rule, which Rule()
			# accepts for ARP rules only.
			if wildcard:
				return '*'
			protocols = {name.upper(): name for name in ['TCP', 'UDP', 'ICMP', 'ICMPv6']}
			if upper_value in protocols:
				return protocols[upper_value]
			raise ValueError(error)

		if field == 'direction':
			if upper_value in ['IN', 'OUT']:
				return upper_value
			raise ValueError(error)

		if field == 'action':
			if upper_value in ['DENY', 'REJECT']:
				return 'DENY'
			if upper_value in ['ALLOW', 'ACCEPT']:
				return 'ALLOW'
			raise ValueError(error)

		raise ValueError('Unknown field %r' % (field,))

	def __repr__(self, format='basic'):
		if format == 'detail':
			return '<switch:%s, vlan:%s, priority:%d, in_port:%s, dl_src:%s, dl_dst:%s,' \
					' dl_type:%s, nw_src:%s, nw_dst:%s, ipv6_src:%s, ipv6_dst:%s,' \
					' nw_proto:%s, tp_src:%s, tp_dst:%s, direction:%s, actions:%s>' \
					% (self.switch, self.vlan, self.priority, self.in_port, \
						self.dl_src, self.dl_dst, self.dl_type, self.nw_src, self.nw_dst, \
						self.ipv6_src, self.ipv6_dst, self.nw_proto, self.tp_src, \
						self.tp_dst, self.direction, self.actions)
		if format == 'no description':
			return '<%s, %s, %d, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s>' \
				% (self.switch, self.vlan, self.priority, self.in_port, self.dl_src, \
					self.dl_dst, self.dl_type, self.nw_src, self.nw_dst, self.ipv6_src, \
					self.ipv6_dst, self.nw_proto, self.tp_src, self.tp_dst, self.actions)
		return '<%s, %s, %s, %s, %s, %s, %s>' \
			% (self.direction, self.nw_proto, self.nw_src, self.tp_src, \
				self.nw_dst, self.tp_dst, self.actions)

	def __eq__(self, rhs):
		return self.issubset(rhs) and rhs.issubset(self)

	def disjoint(self, subset_rule):
		# TODO support for multiple protocols
		if Rule.scopedisjoint(self.switch, subset_rule.switch) or \
			Rule.scopedisjoint(self.vlan, subset_rule.vlan) or \
			Rule.portdisjoint(self.in_port, subset_rule.in_port) or \
			Rule.scopedisjoint(self.dl_src, subset_rule.dl_src, '*') or \
			Rule.scopedisjoint(self.dl_dst, subset_rule.dl_dst, '*') or \
			not self.dl_type == subset_rule.dl_type or \
			Rule.ipv6disjoint(self.ipv6_src, subset_rule.ipv6_src) or \
			Rule.ipv6disjoint(self.ipv6_dst, subset_rule.ipv6_dst) or \
			Rule.ipdisjoint(self.nw_src, subset_rule.nw_src) or \
			Rule.ipdisjoint(self.nw_dst, subset_rule.nw_dst) or \
			not self.nw_proto == subset_rule.nw_proto or \
			Rule.portdisjoint(self.tp_src, subset_rule.tp_src) or \
			Rule.portdisjoint(self.tp_dst, subset_rule.tp_dst) or \
			not self.direction == subset_rule.direction:
			return True
		return False

	def issubset(self, subset_rule):
		# TODO support for multiple protocols
		if Rule.scopeinrange(self.switch, subset_rule.switch) and \
			Rule.scopeinrange(self.vlan, subset_rule.vlan) and \
			Rule.portinrange(self.in_port, subset_rule.in_port) and \
			Rule.scopeinrange(self.dl_src, subset_rule.dl_src, '*') and \
			Rule.scopeinrange(self.dl_dst, subset_rule.dl_dst, '*') and \
			self.dl_type == subset_rule.dl_type and \
			Rule.ipv6inrange(self.ipv6_src, subset_rule.ipv6_src) and \
			Rule.ipv6inrange(self.ipv6_dst, subset_rule.ipv6_dst) and \
			Rule.ipinrange(self.nw_src, subset_rule.nw_src) and \
			Rule.ipinrange(self.nw_dst, subset_rule.nw_dst) and \
			self.nw_proto == subset_rule.nw_proto and \
			Rule.portinrange(self.tp_src, subset_rule.tp_src) and \
			Rule.portinrange(self.tp_dst, subset_rule.tp_dst) and \
			self.direction == subset_rule.direction:
			return True
		return False

	def scopeinrange(first, second, everything='all'):
		# A switch, VLAN or MAC address: one value, or the value for every one.
		# Ryu installs a rule posted to 'all' on every switch, or for every
		# VLAN, so 'all' holds every ID; for MAC addresses it is '*'.
		return second == everything or first == second

	def scopedisjoint(first, second, everything='all'):
		return first != second and everything not in (first, second)

	def portinrange(first, second):
		# Compare bounds: building sets of values took milliseconds for '*',
		# which has 65,536 of them, and every pair of rules needs several checks.
		first_low, first_high = Rule.range_bounds('port', first)
		second_low, second_high = Rule.range_bounds('port', second)
		return second_low <= first_low and first_high <= second_high

	def portstr2range(x):
		res = list()
		if x == '*':
			x = '0-65535'
		if '-' in x:
			first, second = x.split('-')
			first, second = int(first), int(second)
			res.extend(range(first, second + 1))
		else:
			num = int(x)
			res.append(num)
		return res

	def portrange2str(x):
		if len(x) > 1:
			return '%d-%d' % (x[0], x[-1])
		return str(x[0])

	def ipinrange(first, second):
		# Every IPv4 address value is one contiguous range, so bounds decide
		# this as well as IPSets did, without building them. range_bounds()
		# rejects IPv6, which IPSets kept apart from IPv4.
		first_low, first_high = Rule.range_bounds('ip', first)
		second_low, second_high = Rule.range_bounds('ip', second)
		return second_low <= first_low and first_high <= second_high

	def ipv6inrange(first, second):
		first_low, first_high = Rule.range_bounds('ipv6', first)
		second_low, second_high = Rule.range_bounds('ipv6', second)
		return second_low <= first_low and first_high <= second_high

	def ipv6disjoint(first, second):
		first_low, first_high = Rule.range_bounds('ipv6', first)
		second_low, second_high = Rule.range_bounds('ipv6', second)
		return first_high < second_low or second_high < first_low

	def portdisjoint(first, second):
		first_low, first_high = Rule.range_bounds('port', first)
		second_low, second_high = Rule.range_bounds('port', second)
		return first_high < second_low or second_high < first_low

	def ipdisjoint(first, second):
		first_low, first_high = Rule.range_bounds('ip', first)
		second_low, second_high = Rule.range_bounds('ip', second)
		return first_high < second_low or second_high < first_low

	def find_attribute_set(self, subset_rule):
		'''
		The attributes to split on where the two rules differ, in a fixed order
		'''
		# A list, not a set: a set of strings iterates in an order that changes
		# with PYTHONHASHSEED, which made the resolved rules differ between
		# runs. Splitting on the destination first tends to give fewer pieces.
		attributes = ['tp_dst', 'nw_dst', 'tp_src', 'nw_src', 'in_port', 'ipv6_dst', 'ipv6_src']
		return [attribute for attribute in attributes
			if getattr(self, attribute) != getattr(subset_rule, attribute)]

	def get_attribute_range(self, attribute, format = 'range'):
		if attribute == 'in_port' or attribute == 'tp_src' or attribute == 'tp_dst':
			if format == 'string':
				return getattr(self, attribute)
			return Rule.portstr2range(getattr(self, attribute))
		elif attribute == 'nw_src' or attribute == 'nw_dst':
			if format == 'string':
				return getattr(self, attribute)
			return Rule.ipstr2range(getattr(self, attribute))
		else:
			return getattr(self, attribute)

	def set_attribute_range(self, attribute, start, end, offset):
		if attribute == 'in_port' or attribute == 'tp_src' or attribute == 'tp_dst':
			if offset == -1:
				new_range = range(start, end)
			elif offset == 1:
				new_range = range(start + 1, end + 1)
			else:
				new_range = range(start, end + 1)
			if len(new_range) > 1:
				new_str = '%d-%d' % (new_range[0], new_range[-1])
			else:
				new_str = '%d' % (new_range[0], )
			setattr(self, attribute, new_str)
		else:
			# Bounds are integers, so name the version: a small IPv6 address
			# would otherwise be read as IPv4.
			version = 6 if attribute in ('ipv6_src', 'ipv6_dst') else 4
			if offset == -1:
				end = end - 1
			elif offset == 1:
				start = start + 1
			new_range = Rule.iprange2str(IPRange(IPAddress(start, version), IPAddress(end, version)))
			setattr(self, attribute, new_range)

	def iprange2str(ip_range):
		# first and last rather than len(), which netaddr refuses for more than
		# sys.maxsize addresses, as in most IPv6 ranges.
		first = IPAddress(ip_range.first, ip_range.version)
		if ip_range.first != ip_range.last:
			return '%s-%s' % (first, IPAddress(ip_range.last, ip_range.version))
		return str(first)

	def ipstr2range(ip_str, format='range'):
		init = IPRange if format == 'range' else IPSet
		if ip_str == '*':
			ip_str = '0.0.0.0/0'
		if '*' in ip_str:
			ipglob = IPGlob(ip_str)
			iprange = IPRange(ipglob[0], ipglob[-1])
			return iprange if format == 'range' else init(iprange)
		if '-' in ip_str:
			start, end = ip_str.split('-')
			iprange = IPRange(start, end) # start[:start.rindex('.') + 1] + 
			return iprange if format == 'range' else init(iprange)
		else:
			if format == 'range':
				network = IPNetwork(ip_str)
				return init(network[0], network[-1])
			return init([ip_str])

	def set_fields(self, other):
		for field in other._fields_:
			setattr(self, field[0], getattr(other, field[0]))

	def _range_type(attribute, r_1, r_2):
		if attribute in ['nw_src', 'nw_dst']:
			return 'ip'
		if attribute in ['ipv6_src', 'ipv6_dst']:
			return 'ipv6'
		if attribute in ['in_port', 'tp_src', 'tp_dst']:
			return 'port'
		# Before '.', which an IPv6 address can also hold, as in ::ffff:1.2.3.4.
		if ':' in r_1 or ':' in r_2:
			return 'ipv6'
		if '.' in r_1 or '.' in r_2:
			return 'ip'
		if all(value == '*' or value.isdigit() or '-' in value for value in [r_1, r_2]):
			return 'port'
		return None

	def contiguous(r_1, r_2, attribute=None):
		range_type = Rule._range_type(attribute, r_1, r_2)
		if range_type is None:
			return False
		# Compare integers: adding 1 to the IPAddress 255.255.255.255 raises
		# IndexError, which made ANY and ranges ending there crash.
		start_1, end_1 = Rule.range_bounds(range_type, r_1)
		start_2, end_2 = Rule.range_bounds(range_type, r_2)
		return end_1 + 1 == start_2 or end_2 + 1 == start_1

	def combine_range(r_1, r_2, attribute=None):
		range_type = Rule._range_type(attribute, r_1, r_2)
		if range_type == 'ip':
			range_1 = Rule.ipstr2range(r_1)
			range_2 = Rule.ipstr2range(r_2)
			return Rule.iprange2str(
				IPRange(min(range_1[0], range_2[0]), max(range_1[-1], range_2[-1]))
			)
		if range_type == 'port':
			range_1 = Rule.portstr2range(r_1)
			range_2 = Rule.portstr2range(r_2)
			return Rule.portrange2str(
				range(min(range_1[0], range_2[0]), max(range_1[-1], range_2[-1]) + 1)
			)
		if range_type == 'ipv6':
			(start_1, end_1), (start_2, end_2) = [Rule.range_bounds('ipv6', value)
				for value in (r_1, r_2)]
			return Rule.bounds_range('ipv6', min(start_1, start_2), max(end_1, end_2))
		return None

	def range_bounds(kind, value):
		# The first and last value of an 'ip' or 'port' range, as integers.
		# Ports are parsed directly, without portstr2range's list of values, and
		# checked as _sanity_check checks them since #3: a malformed range such
		# as '80-' raises ValueError, and a reversed one such as '10-5' is not
		# reordered.
		if kind == 'ipv6':
			# '*', an address, a range or a CIDR block, with prefixes as ranges.
			if value == '*':
				return 0, 2 ** 128 - 1
			first, _, last = value.partition('-')
			addresses = IPRange(first, last) if last else IPNetwork(value)
			if addresses.version != 6:
				raise ValueError('Invalid IPv6 range %r' % (value,))
			return addresses.first, addresses.last
		if kind == 'ip':
			addresses = Rule.ipstr2range(value)
			# nw_src and nw_dst hold IPv4 only. Bounds are bare integers, so an
			# IPv6 range such as '::5-::a' would compare, and split() would
			# rebuild it, as the IPv4 range 0.0.0.5-0.0.0.10.
			if addresses.version != 4:
				raise ValueError('Invalid IPv4 range %r' % (value,))
			return addresses.first, addresses.last
		if value == '*':
			return 0, 65535
		# isascii() because isdecimal() also accepts digits such as '٨٠'.
		bounds = value.split('-') if isinstance(value, str) and value.isascii() else []
		if 1 <= len(bounds) <= 2 and all(bound.isdecimal() for bound in bounds):
			low, high = int(bounds[0]), int(bounds[-1])
			if low <= high <= 65535:
				return low, high
		raise ValueError('Invalid port range %r' % (value,))

	def bounds_range(kind, start, end):
		# The range string for integer bounds, written as split() writes ranges.
		if kind == 'ip':
			return Rule.iprange2str(IPRange(start, end))
		if kind == 'ipv6':
			# Name the version: small IPv6 bounds would otherwise read as IPv4.
			return Rule.iprange2str(IPRange(IPAddress(start, 6), IPAddress(end, 6)))
		return Rule.portrange2str(range(start, end + 1))


class ResolvedPolicy(list):
	'''A list of rules whose actions are applied in first-match order.'''

	def copy(self):
		'''Return a shallow copy that retains first-match semantics.'''
		return ResolvedPolicy(self)


class AnomalyResolver:

	# Every match field appears before the action and the terminal node.
	attr_list = [
		'direction', 'nw_proto', 'switch', 'vlan', 'dl_type', 'dl_src', 'dl_dst',
		'in_port', 'nw_src', 'ipv6_src', 'tp_src', 'nw_dst', 'ipv6_dst', 'tp_dst',
		'actions', 'None',
	]
	attr_dict = {}
	# Fields that resolution can't split, each with the value that stands for
	# every value: 'all switches except 1' isn't a rule. Each combination of
	# the values that rules name is resolved separately instead.
	scope_fields = [('switch', 'all'), ('vlan', 'all'), ('dl_src', '*'), ('dl_dst', '*')]
	tree = None

	def __init__(self, log_output = 'console', log_level = 'INFO'):

		self.attr_dict = {key: 0 for key in self.attr_list}
		self.tree = None

		self.resolver_logger = logging.getLogger('AnomalyResolver.%s' % id(self))
		self.resolver_logger.propagate = False
		self.resolver_logger.setLevel(logging.DEBUG)
		formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s' \
			' - %(message)s')
		log_level = str(log_level).upper()
		if log_level not in ['CRITICAL', 'ERROR', 'WARNING', 'INFO', 'DEBUG', 'NOTSET']:
			log_level = 'INFO'
		log_level = getattr(logging, log_level)
		if 'file' in log_output:
			self.LOG_FILENAME = 'anomaly_resolver.log'
			file_handler = logging.FileHandler(self.LOG_FILENAME)
			file_handler.setFormatter(formatter)
			file_handler.setLevel(log_level)
			self.resolver_logger.addHandler(file_handler)
		if 'console' in log_output:
			console_handler = logging.StreamHandler()
			console_handler.setFormatter(formatter)
			console_handler.setLevel(log_level)
			self.resolver_logger.addHandler(console_handler)
		self.resolver_logger.info('Start Anomaly Resolver')

	def detect_anomalies(self, rules_list):
		# Logging and indexed redundancy checks share a snapshot of the input.
		rules_list = list(rules_list)
		self.resolver_logger.info('Perform Detection\nRules list:\n\t' + \
			'\n\t'.join(map(str, rules_list)))

		rule_redundant = dict()
		for (index_0, rule_0), (_, rule_1) in itertools.combinations(enumerate(rules_list), 2):
			if rule_0.disjoint(rule_1):
				continue
			later_inside_earlier = rule_1.issubset(rule_0)
			if later_inside_earlier or rule_0.issubset(rule_1):
				if rule_0.actions == rule_1.actions:
					# A later rule inside rule_0 never matches, but rule_0 inside
					# rule_1 may still be needed because of a rule in between.
					if not later_inside_earlier:
						if index_0 not in rule_redundant:
							rule_redundant[index_0] = self.redundant(rule_0,
								rules_list[index_0 + 1:])
						if not rule_redundant[index_0]:
							continue
					self.resolver_logger.info('Redundancy Anomaly\n\t%s\n\t%s', \
						str(rule_0), str(rule_1))
				elif later_inside_earlier:
					self.resolver_logger.info('Shadowing Anomaly\n\t%s\n\t%s', \
						str(rule_0), str(rule_1))
				continue
			if rule_0.actions != rule_1.actions:
				self.resolver_logger.info('Correlation Anomaly\n\t%s\n\t%s', \
					str(rule_0), str(rule_1))
	
	def resolve_anomalies(self, old_rules_list):
		'''Resolve source rules or copy a policy already in first-match order.'''
		if isinstance(old_rules_list, ResolvedPolicy):
			return old_rules_list.copy()

		# Read the rules before anything else: an iterator can be read only
		# once, and pieces record original rules by their index in this list.
		old_rules_list = list(old_rules_list)
		self.resolver_logger.info('Perform Resolving\nOld rules list:\n\t' + \
			'\n\t'.join(map(str, old_rules_list)))
		new_rules_list = list()
		scopes = self.scopes(old_rules_list)
		for scope in scopes:
			if len(scopes) > 1:
				self.resolver_logger.info('Resolving %s', ', '.join('%s %s' % (field, value)
					for (field, _), value in zip(self.scope_fields, scope)))
			# insert() and split() change the rules they are given, so resolve
			# copies: copies of the rules that apply to this switch, VLAN and
			# MAC addresses, narrowed to them, as the pieces of a rule for 'all'
			# can't be split by switch. The narrowing only places the pieces.
			# The caller's rules, unchanged and with the values they were
			# written for, decide the action of each piece afterwards: a rule
			# for one switch is more specific than the same rule for 'all'.
			pieces = list()
			for index, rule in enumerate(old_rules_list):
				if self.applies(rule, scope):
					working_rule = Rule()
					working_rule.set_fields(rule)
					for (field, _), value in zip(self.scope_fields, scope):
						setattr(working_rule, field, value)
					working_rule._origins = frozenset([index])
					self.insert(working_rule, pieces)
			self.complete_origins(pieces, old_rules_list)
			self.set_actions(pieces, old_rules_list)
			# The origins index old_rules_list and mean nothing once the actions
			# are set, so drop them rather than leave them for a later call to
			# trust. complete_origins() checked that every piece has both.
			for piece in pieces:
				del piece._origins, piece._has_inner
			new_rules_list.extend(pieces)
		new_rules_list = self.remove_redundant_rules(new_rules_list)
		# TODO reassign priority
		
		self.resolver_logger.info('New rules list:\n\t' + \
			'\n\t'.join(map(str, new_rules_list)))
		self.resolver_logger.info('Finish anomalies resolving')
		return ResolvedPolicy(new_rules_list)

	@staticmethod
	def applies(rule, scope):
		'''
		Whether rule applies to scope, a value for each of scope_fields
		'''
		return all(Rule.scopeinrange(value, getattr(rule, field), everything)
			for (field, everything), value in zip(AnomalyResolver.scope_fields, scope))

	@staticmethod
	def scopes(rules_list):
		'''
		The values of scope_fields to resolve separately, most specific first
		'''
		# Each switch, VLAN and MAC address that a rule names is resolved with
		# the rules for every value added, such as the rules for 'all', and
		# the value for every value stands for the ones no rule names. The
		# resolved rules for a combination decide every packet there that any
		# rule matches, so combinations with more named values come first,
		# and each later one only decides packets no earlier one covers.
		fields = AnomalyResolver.scope_fields
		wildcards = tuple(everything for _, everything in fields)

		def meet(first, second):
			# The combination that both cover, or None when they name different
			# values for a field.
			result = list()
			for everything, one, other in zip(wildcards, first, second):
				if one != everything and other != everything and one != other:
					return None
				result.append(other if one == everything else one)
			return tuple(result)

		# A combination has the same rules, and so decides the same packets,
		# as the meet of the scopes of the rules that apply to it. So the
		# only combinations needed are the scopes rules carry, the combination
		# of all wildcards, and their meets. Their number follows the scopes
		# rules actually carry, not the product of every value of every field.
		# Each one also has rules of its own: every value it names comes from
		# a rule that applies there but to no more general combination, so
		# none of them can be left to a later one.
		candidates = set([wildcards] + [tuple(getattr(rule, field) for field, _ in fields)
			for rule in rules_list])
		pending = list(candidates)
		while pending:
			scope = pending.pop()
			for other in list(candidates):
				combined = meet(scope, other)
				if combined is not None and combined not in candidates:
					candidates.add(combined)
					pending.append(combined)

		# Most named values first. Within a count, in the order of the values,
		# where None sorts before strings and the wildcard last.
		def rank(value, everything):
			return (value == everything, value is not None, value or '')

		return sorted(candidates, key=lambda scope: (sum(value == everything
			for everything, value in zip(wildcards, scope)),
			[rank(value, everything) for everything, value in zip(wildcards, scope)]))

	@staticmethod
	def complete_origins(rules_list, original_rules):
		'''
		Record in each rule every original rule containing it
		'''
		# resolve() and split() pass a piece's origins only to pieces inside or
		# equal to it, so the origins they record are right, but they can miss
		# one. Pieces that overlap are nested, the inner one first; every
		# packet of an original rule stays on a piece that records the rule;
		# and a piece records every origin of the pieces containing it. So a
		# piece misses an original rule containing it only when pieces inside
		# it that record the rule cover all of it. No packet reaches such a
		# piece, but remove_redundant_rules reads its action. The piece has
		# _has_inner set, and every original rule containing it contains the
		# pieces inside it too. So check the origins of the nearest one, the
		# first found looking back, which are complete already as the list is
		# walked in order.
		for index, rule in enumerate(rules_list):
			# resolve_anomalies records both on every piece, with at least the
			# original rule it was cut from. Refuse anything else rather than
			# decide a piece from part of its original rules.
			if '_origins' not in vars(rule) or '_has_inner' not in vars(rule) or \
				not rule._origins:
				raise RuntimeError('No original rule recorded for %s' % (rule,))
			if not rule._has_inner:
				continue
			for inner_rule in reversed(rules_list[:index]):
				if not inner_rule.disjoint(rule):
					# The walk relies on pieces that overlap being nested, the
					# inner one first. Checking that costs one comparison.
					if not inner_rule.issubset(rule):
						raise RuntimeError('Piece %s overlaps the later piece %s '
							'without lying inside it' % (inner_rule, rule))
					rule._origins |= frozenset(origin for origin in
						inner_rule._origins - rule._origins
						if rule.issubset(original_rules[origin]))
					break

	def set_actions(self, rules_list, original_rules):
		'''
		Give each rule the action of the most specific original rules it records
		'''
		# insert() decides conflicts between pieces of rules, and a piece can be
		# inside, equal to or outside another piece when their original rules
		# are related differently. Decide each piece from the original rules
		# containing it instead, which resolve_anomalies records in _origins.
		# Each original rule's packets stay on pieces inside it, and pieces
		# that overlap are nested, the inner one first, so every packet that
		# reaches a piece matches exactly these rules. A rule strictly inside
		# another wins, and among rules that overlap without either containing
		# the other, DENY wins.
		for rule in rules_list:
			covering = [original_rules[origin] for origin in sorted(rule._origins)]
			if not covering:
				# Every piece resolve_anomalies cuts records at least the
				# original rule it was cut from, until its action is set. So
				# this is a rule it didn't cut or has already decided, or a bug.
				raise RuntimeError('No original rule recorded for %s' % (rule,))
			most_specific = [original for original in covering if not any(
				other.issubset(original) and not original.issubset(other)
				for other in covering)]
			# Fail closed: only an explicit ALLOW from every most specific
			# rule allows, so an unexpected action value can't open traffic.
			actions = set(original.actions for original in most_specific)
			action = 'ALLOW' if actions == {'ALLOW'} else 'DENY'
			if rule.actions != action:
				self.resolver_logger.info('Set action of %s to %s', str(rule), action)
				rule.actions = action

	def remove_redundant_rules(self, rules_list):
		'''
		Return rules_list without the rules that later rules make redundant
		'''
		# Walk from the end so every rule is checked against the rules that
		# actually remain after it.
		kept_rules = list()
		redundant_rules = list()
		for rule in reversed(rules_list):
			if self.redundant(rule, reversed(kept_rules)):
				redundant_rules.append(rule)
			else:
				kept_rules.append(rule)
		for rule in reversed(redundant_rules):
			self.resolver_logger.info('Redundant rule %s', str(rule))
		return kept_rules[::-1]

	@staticmethod
	def redundant(rule, later_rules):
		'''
		Whether the first later rule that contains rule has the same action,
		with no overlapping rule of a different action before it
		'''
		# Stop at the first later rule that contains rule, as in the paper. An
		# overlapping rule with a different action before it would take over
		# some of rule's packets. The check is conservative: a rule covered only
		# by several later rules together is kept. Only containment matters for
		# a later rule with the same action, and any overlap for one with a
		# different action, so each later rule needs a single check.
		for later_rule in later_rules:
			if rule.actions == later_rule.actions:
				if rule.issubset(later_rule):
					return True
			elif not rule.disjoint(later_rule):
				return False
		return False


	def _uses_default_insertion_hooks(self):
		return (getattr(self.insert, '__func__', None) is AnomalyResolver._default_insert
			and getattr(self.resolve, '__func__', None) is AnomalyResolver._default_resolve
			and getattr(self.split, '__func__', None) is AnomalyResolver._default_split)

	def _run_insertions(self, steps):
		# Finish each requested operation before resuming its parent.
		operations = {'insert': self._insert_steps, 'resolve': self._resolve_steps,
			'split': self._split_steps}
		stack = [steps]
		result = None
		while stack:
			try:
				operation, args = stack[-1].send(result)
			except StopIteration as completed:
				stack.pop()
				result = completed.value
			else:
				stack.append(operations[operation](*args))
				result = None
		return result

	def insert(self, r, new_rules_list):
		'''
		Insert the rule r into new_rules_list
		'''
		steps = self._insert_steps(r, new_rules_list)
		if self._uses_default_insertion_hooks():
			self._run_insertions(steps)
			return

		# Invoke custom hooks after the generator suspends to keep the
		# synchronous call depth of the public methods.
		inserted = None
		while True:
			try:
				operation, args = steps.send(inserted)
			except StopIteration:
				return
			inserted = getattr(self, operation)(*args)

	def _insert_steps(self, r, new_rules_list):
		has_inner = False
		if not new_rules_list:
			new_rules_list.append(r)
		else:
			inserted = False
			for subset_rule in new_rules_list:

				if not r.disjoint(subset_rule):
					inserted = yield 'resolve', (r, subset_rule, new_rules_list)
					if inserted:
						break
					# resolve() passes over subset_rule only when it lies inside r.
					has_inner = True
			if not inserted:
				new_rules_list.append(r)
		r._has_inner = has_inner

	def resolve(self, rule, subset_rule, new_rules_list):
		'''
		Resolve anomalies between two rules r and s
		'''
		steps = self._resolve_steps(rule, subset_rule, new_rules_list)
		if self._uses_default_insertion_hooks():
			return self._run_insertions(steps)

		while True:
			try:
				operation, args = next(steps)
			except StopIteration as completed:
				return completed.value
			getattr(self, operation)(*args)

	def _resolve_steps(self, rule, subset_rule, new_rules_list):
		# Actions are decided afterwards by set_actions(), from the original
		# rules each piece records, so here only the placement of the pieces
		# and those records matter.
		if rule.issubset(subset_rule) and subset_rule.issubset(rule):
			self.resolver_logger.info('Remove rule %s' % (str(rule),))
			subset_rule._origins |= rule._origins
			return True
		if rule.issubset(subset_rule):
			self.resolver_logger.info('Reodering %s before %s' % \
				(str(rule), str(subset_rule)))
			rule._origins |= subset_rule._origins
			subset_rule._has_inner = True
			insert_idx = self.position(new_rules_list, subset_rule)
			new_rules_list.insert(insert_idx, rule)
			return True
		if subset_rule.issubset(rule):
			subset_rule._origins |= rule._origins
			return False
		subset_idx = self.position(new_rules_list, subset_rule)
		if subset_idx is not None:
			del new_rules_list[subset_idx]
		attribute_set = rule.find_attribute_set(subset_rule)

		for attribute in attribute_set:
			yield 'split', (rule, subset_rule, attribute, new_rules_list)
		# What is left of both rules is their common part.
		subset_rule._origins |= rule._origins
		yield 'insert', (subset_rule, new_rules_list)
		return True

	@staticmethod
	def position(rules_list, rule):
		'''
		Index of rule in rules_list, compared by identity
		'''
		# list.index and list.remove use Rule.__eq__, which ignores the action
		# and would match another rule covering the same packets.
		for index, other_rule in enumerate(rules_list):
			if other_rule is rule:
				return index
		return None

	def split(self, rule, subset_rule, attribute, new_rules_list):
		'''
		Split overlapping rules r and s based on attribute a
		'''
		steps = self._split_steps(rule, subset_rule, attribute, new_rules_list)
		if self._uses_default_insertion_hooks():
			self._run_insertions(steps)
		else:
			for operation, args in steps:
				getattr(self, operation)(*args)

	def _split_steps(self, rule, subset_rule, attribute, new_rules_list):
		self.resolver_logger.info('Overlapping rule %s, %s' % (str(rule), str(subset_rule)))
		# Integer bounds, rather than get_attribute_range's list of every port.
		kind = {'nw_src': 'ip', 'nw_dst': 'ip', 'ipv6_src': 'ipv6', 'ipv6_dst': 'ipv6'}.get(
			attribute, 'port')
		rule_start, rule_end = Rule.range_bounds(kind, getattr(rule, attribute))
		subset_rule_start, subset_rule_end = Rule.range_bounds(kind,
			getattr(subset_rule, attribute))

		left = min(rule_start, subset_rule_start)
		right = max(rule_end, subset_rule_end)
		common_start = max(rule_start, subset_rule_start)
		common_end = min(rule_end, subset_rule_end)

		if rule_start > subset_rule_start:
			copy_rule = Rule()
			copy_rule.set_fields(subset_rule)
			copy_rule._origins = subset_rule._origins
			copy_rule.set_attribute_range(attribute, left, common_start, -1)
			yield 'insert', (copy_rule, new_rules_list)
		elif rule_start < subset_rule_start:
			copy_rule = Rule()
			copy_rule.set_fields(rule)
			copy_rule._origins = rule._origins
			copy_rule.set_attribute_range(attribute, left, common_start, -1)
			yield 'insert', (copy_rule, new_rules_list)
		if rule_end > subset_rule_end:
			copy_rule = Rule()
			copy_rule.set_fields(rule)
			copy_rule._origins = rule._origins
			copy_rule.set_attribute_range(attribute, common_end, right, 1)
			yield 'insert', (copy_rule, new_rules_list)
		elif rule_end < subset_rule_end:
			copy_rule = Rule()
			copy_rule.set_fields(subset_rule)
			copy_rule._origins = subset_rule._origins
			copy_rule.set_attribute_range(attribute, common_end, right, 1)
			yield 'insert', (copy_rule, new_rules_list)
		rule.set_attribute_range(attribute, common_start, common_end, 0)
		subset_rule.set_attribute_range(attribute, common_start, common_end, 0)

	# Save the original wrappers so replacing a method on the class still
	# dispatches to the replacement.
	_default_insert = insert
	_default_resolve = resolve
	_default_split = split
	
	def merge_contiguous_rules(self, rule_list, *, rule_tree_path = DEFAULT_RULE_TREE_PATH,
			merged_tree_path = DEFAULT_MERGED_TREE_PATH):
		'''Return the merged policy in first-match order and plot both rule lists.'''
		original_rules = list(rule_list)
		merged_rules = []
		for rule in original_rules:
			# Each join replaces two neighbors with their exact union at the
			# same position. The replacement may also join its new predecessor.
			while merged_rules:
				joined = self._merge_rule_pair(merged_rules[-1], rule)
				if joined is None:
					break
				merged_rules.pop()
				rule = joined
			merged_rules.append(rule)

		for rules, path in ((original_rules, rule_tree_path), (merged_rules, merged_tree_path)):
			self.construct_rule_tree(rules, plot=False)
			self.tree.graph['show_rule_positions'] = True
			self.plot_firewall_rule_tree(file_name = path)
		return merged_rules

	@staticmethod
	def _merge_rule_pair(first, second):
		'''Join adjacent rules with a common action and one mergeable range.'''
		# A subclass may add match fields or change how a rule matches.
		if type(first) is not Rule or type(second) is not Rule:
			return None
		if first.actions != second.actions:
			return None
		range_fields = first.find_attribute_set(second)
		for field, _ in Rule._fields_:
			if field in ('priority', 'actions') or field in range_fields:
				continue
			if getattr(first, field) != getattr(second, field):
				return None

		union = None
		for field in range_fields:
			first_value = getattr(first, field)
			second_value = getattr(second, field)
			kind = Rule._range_type(field, first_value, second_value)
			first_bounds = Rule.range_bounds(kind, first_value)
			second_bounds = Rule.range_bounds(kind, second_value)
			if first_bounds == second_bounds:
				continue
			first_start, first_end = first_bounds
			second_start, second_end = second_bounds
			if union is not None or max(first_start, second_start) > min(first_end, second_end) + 1:
				return None
			union = (field, kind, min(first_start, second_start), max(first_end, second_end))
		if union is None:
			return None

		field, kind, start, end = union
		joined = Rule()
		joined.set_fields(first)
		setattr(joined, field, Rule.bounds_range(kind, start, end))
		return joined
		
	def construct_rule_tree(self, rule_list, plot=True):
		'''
		'''
		self.attr_dict = {key: 0 for key in self.attr_list}
		self.tree = nx.DiGraph()
		attr = self.attr_list[0]
		self.attr_dict[attr] = self.attr_dict[attr] + 1
		root_node = str(self.attr_dict[attr]) + '. ' + attr
		self.tree.add_node(root_node, attr = attr)
		for position, rule in enumerate(rule_list, start=1):
			leaf = self.tree_insert(root_node, rule)
			# Existing tree_insert overrides may omit the leaf return value.
			if leaf in self.tree:
				self.tree.nodes[leaf].setdefault('rule_positions', []).append(position)
		if plot:
			self.plot_firewall_rule_tree()
		self.resolver_logger.debug('Nodes %s', list(self.tree.nodes()))
		self.resolver_logger.debug('Edges %s', list(self.tree.edges()))

	def get_rule_tree_root(self):
		'''
		'''
		attr_list = self.attr_list
		if self.tree:
			return '1. ' + attr_list[0]
		return None

	def plot_firewall_rule_tree(self, file_name = DEFAULT_RULE_TREE_PATH):
		mpl_config_dir = os.path.join(tempfile.gettempdir(), 'anomaly-resolver-mpl')
		os.makedirs(mpl_config_dir, exist_ok=True)
		os.environ.setdefault('MPLCONFIGDIR', mpl_config_dir)

		import matplotlib
		matplotlib.use('Agg')
		import matplotlib.pyplot as plt

		output_dir = os.path.dirname(file_name)
		if output_dir:
			os.makedirs(output_dir, exist_ok=True)

		figure = plt.figure(figsize = (16, 16))
		tree = self.tree
		pos = hierarchy_pos(tree)
		labels = {node: node for node in tree}
		if tree.graph.get('show_rule_positions'):
			for node, positions in nx.get_node_attributes(tree, 'rule_positions').items():
				labels[node] = ', '.join(f'#{position}' for position in positions)
		nx.draw(tree, pos, labels=labels, with_labels = True)
		edge_labels = nx.get_edge_attributes(tree, 'range')
		for edge, value in edge_labels.items():
			if tree.nodes[edge[0]].get('attr') in ('switch', 'vlan'):
				edge_labels[edge] = repr(value)
		nx.draw_networkx_edge_labels(tree, pos, rotate=False, edge_labels=edge_labels)
		figure.savefig(file_name)
		plt.close(figure)

	def tree_insert(self, node, rule):
		'''
		Insert the rule below node and return the leaf for its path.
		'''
		tree = self.tree
		attr_list = self.attr_list
		attr_dict = self.attr_dict
		# Look up this node and edge only: nx.get_node_attributes and
		# get_edge_attributes build a dict of the whole tree on every call.
		attr = tree.nodes[node]['attr']
		for snode in tree.successors(node):
			edge_range = tree.edges[node, snode]['range']
			if rule.get_attribute_range(attr, format = 'string') == edge_range:
				return self.tree_insert(snode, rule)
		idx = attr_list.index(attr) + 1
		if idx >= len(attr_list):
			return node
		next_attr = attr_list[idx]
		attr_dict[next_attr] = attr_dict[next_attr] + 1
		next_node = str(attr_dict[next_attr]) + ('. ' + next_attr if next_attr != 'None' else '')
		tree.add_node(next_node, attr = next_attr)
		tree.add_edge(node, next_node, range = rule.get_attribute_range(attr, format = 'string'))
		if next_attr == 'None':
			return next_node
		return self.tree_insert(next_node, rule)

	def merge(self, n):
		'''
		Merges the edges of node n whose subtrees hold the same rules
		for all edge e in n.edges:
			merge(e.node)
		group n.edges by the rules in their subtrees
		for each group:
			join the ranges that overlap or are contiguous into intervals
			keep one edge per interval, with the interval as its range
		'''
		# This tree operation preserves the set of reachable actions. Ordered
		# policies are merged by merge_contiguous_rules before tree construction.
		tree = self.tree
		tree.graph.pop('show_rule_positions', None)
		edges = tree.edges()
		attribute = tree.nodes[n]['attr']
		for e in tree.edges([n]):
			self.merge(e[1])
		if attribute in ('nw_src', 'nw_dst'):
			kind = 'ip'
		elif attribute in ('in_port', 'tp_src', 'tp_dst'):
			kind = 'port'
		else:
			return
		groups = dict()
		for edge in tree.edges([n]):
			groups.setdefault(self.subtree_signature(edge[1]), []).append(edge)
		for group in groups.values():
			if len(group) < 2:
				continue
			# Sort by bounds, then spelling, then subtree, never by node names,
			# which depend on insertion order.
			members = sorted((
				Rule.range_bounds(kind, edges[edge]['range']),
				edges[edge]['range'],
				tuple(map(self._path_sort_key, self.subtree_paths(edge[1]))),
				edge,
			) for edge in group)
			# Each interval: the members it joins and its end so far.
			intervals = list()
			for member in members:
				(start, end) = member[0]
				if intervals and start <= intervals[-1][1] + 1:
					intervals[-1][0].append(member)
					intervals[-1][1] = max(intervals[-1][1], end)
				else:
					intervals.append([[member], end])
			for joined, end in intervals:
				if len(joined) < 2:
					continue
				start = joined[0][0][0]
				nx.set_edge_attributes(tree, {joined[0][3]: Rule.bounds_range(kind, start, end)}, 'range')
				for member in joined[1:]:
					self.removing_edges = []
					self.removing_nodes = []
					self.cut_edge(member[3])
					tree.remove_edges_from(self.removing_edges)
					tree.remove_nodes_from(self.removing_nodes)

	def cut_edge(self, edge):
		'''
		'''
		tree = self.tree
		self.removing_edges.append((edge[0], edge[1]))
		for e in tree.edges([edge[1]]):
			self.cut_edge(e)
		self.removing_nodes.append(edge[1])

	def subtree_equal(self, e_1, e_2):
		'''
		Whether the subtrees below edges e_1 and e_2 hold the same rules
		'''
		return self.subtree_signature(e_1[1]) == self.subtree_signature(e_2[1])

	def subtree_signature(self, node):
		'''
		The set of rules below node, each as the tuple of ranges on its path
		'''
		# A merge can leave two sibling edges with the same range, such as a
		# second 1-10 from merging 1-5 and 6-10. Comparing sets of paths keeps
		# both, where a dict keyed by range would drop one and match different
		# subtrees. A set also ignores the order and number of copies of a rule.
		tree = self.tree
		edges = list(tree.edges([node]))
		if not edges:
			return frozenset([()])
		return frozenset((tree.edges[edge]['range'],) + path
			for edge in edges for path in self.subtree_signature(edge[1]))

	@staticmethod
	def _path_sort_key(path):
		# Switch and VLAN values can be None or strings. Keep their original
		# values on the edges and order None before any string.
		return tuple((value is not None, value) for value in path)

	def subtree_paths(self, node):
		'''
		Every rule below node, as a sorted tuple of range tuples, repeats kept
		'''
		tree = self.tree
		edges = list(tree.edges([node]))
		if not edges:
			return ((),)
		paths = ((tree.edges[edge]['range'],) + path
			for edge in edges for path in self.subtree_paths(edge[1]))
		return tuple(sorted(paths, key=self._path_sort_key))

if __name__ == '__main__':

	# usage of detection and resolving
	srp = SimpleRuleParser('./rules/example_rules_1')
	old_rules_list = srp.rules

	a = AnomalyResolver()
	a.detect_anomalies(old_rules_list)
	new_rules_list = a.resolve_anomalies(old_rules_list)

	# usage of merging rules
	srp = SimpleRuleParser('./rules/example_rules_2')
	rules_list = srp.rules

	a = AnomalyResolver()
	a.merge_contiguous_rules(rules_list)
	
	print('\n\n')
