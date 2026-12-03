import argparse
from pathlib import Path


def build_parser():
	parser = argparse.ArgumentParser(
		description='Anomaly Firewall Rule Detection and Resolution'
	)
	parser.add_argument(
		'--path',
		type=str,
		action='store',
		default='rules/example_rules_1',
		help='path of firewall rules file'
	)
	action_group = parser.add_mutually_exclusive_group()
	action_group.add_argument(
		'--detect',
		action='store_true',
		default=False,
		help='detect anomaly firewall rule'
	)
	action_group.add_argument(
		'--resolve',
		action='store_true',
		default=False,
		help='resolve anomaly firewall rule'
	)
	action_group.add_argument(
		'--merge',
		action='store_true',
		default=False,
		help='merge contiguous firewall rule'
	)
	parser.add_argument(
		'--plot-dir',
		type=Path,
		help='directory for --merge plots (default: img)'
	)
	return parser


def determine_action(args):
	if args.resolve:
		return 'resolve'
	if args.merge:
		return 'merge'
	return 'detect'


def paths_alias(first, second):
	if first.resolve() == second.resolve():
		return True
	try:
		return first.samefile(second)
	except FileNotFoundError:
		return False


def main(argv=None):
	parser = build_parser()
	args = parser.parse_args(argv)

	# Import the heavy runtime only after parsing so `--help` works without
	# optional plotting dependencies being installed.
	from anomaly_resolver import (
		AnomalyResolver, DEFAULT_MERGED_TREE_PATH, DEFAULT_RULE_TREE_PATH, SimpleRuleParser,
	)

	try:
		rules_list = SimpleRuleParser(args.path).rules
	except ValueError as exc:
		parser.error(str(exc))
	resolver = AnomalyResolver()
	action = determine_action(args)

	if action == 'detect':
		resolver.detect_anomalies(rules_list)
	elif action == 'resolve':
		resolver.resolve_anomalies(rules_list)
	else:
		plot_dir = args.plot_dir or DEFAULT_RULE_TREE_PATH.parent
		for path in (plot_dir, *plot_dir.parents):
			if path.exists():
				if not path.is_dir():
					parser.error(f'--plot-dir must be a directory: {plot_dir}')
				break
		rule_tree_path = plot_dir / DEFAULT_RULE_TREE_PATH.name
		merged_tree_path = plot_dir / DEFAULT_MERGED_TREE_PATH.name
		input_path = Path(args.path)
		for output_path in (rule_tree_path, merged_tree_path):
			if paths_alias(output_path, input_path):
				parser.error(f'merge plot output would overwrite the input policy: {output_path}')
		resolver.merge_contiguous_rules(
			rules_list, rule_tree_path=rule_tree_path, merged_tree_path=merged_tree_path,
		)

	return 0


if __name__ == '__main__':
	raise SystemExit(main())
