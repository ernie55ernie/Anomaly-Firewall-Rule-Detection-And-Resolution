from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import main


class MainParserTests(unittest.TestCase):

	def test_defaults_to_detect_when_no_action_is_selected(self):
		parser = main.build_parser()
		args = parser.parse_args([])
		self.assertEqual(main.determine_action(args), 'detect')

	def test_merge_action_is_selected_explicitly(self):
		parser = main.build_parser()
		args = parser.parse_args(['--merge'])
		self.assertEqual(main.determine_action(args), 'merge')

	def test_actions_are_mutually_exclusive(self):
		parser = main.build_parser()
		with self.assertRaises(SystemExit):
			parser.parse_args(['--detect', '--resolve'])

	def test_cli_rejects_two_rules_on_one_line_before_detection(self):
		with TemporaryDirectory() as directory:
			policy = Path(directory) / 'firewall policy'
			policy.write_text(
				'# Example policy\n'
				'1. <IN, TCP, ANY, ANY, ANY, 80, ALLOW>\n'
				'2. <IN, TCP, ANY, ANY, ANY, 81, ALLOW> '
				'3. <IN, TCP, ANY, ANY, ANY, 82, DENY>\n',
				encoding='utf-8',
			)
			result = subprocess.run(
				[sys.executable, main.__file__, '--detect', '--path', str(policy)],
				cwd=directory, capture_output=True, text=True, timeout=60,
			)

		self.assertEqual(result.returncode, 2, result.stderr)
		self.assertIn('Invalid rule format on line 3', result.stderr)
		self.assertIn(str(policy), result.stderr)
		self.assertNotIn('Traceback', result.stderr)
		self.assertNotIn('Start Anomaly Resolver', result.stderr)


class MergeCommandTests(unittest.TestCase):
	POLICY = b'1. <IN, TCP, ANY, ANY, ANY, 80, ALLOW>\n'
	PLOT_NAMES = ('firewall_rule_tree.png', 'merged_tree.png')

	def run_merge(self, directory, policy, *options):
		return subprocess.run(
			[sys.executable, main.__file__, '--merge', '--path', str(policy), *options],
			cwd=directory, capture_output=True, text=True, timeout=60,
		)

	def assert_collision(self, result, destination):
		self.assertEqual(result.returncode, 2, result.stderr)
		self.assertIn('merge plot output would overwrite the input policy', result.stderr)
		self.assertIn(destination.name, result.stderr)

	def test_merge_rejects_either_default_plot_path_as_input(self):
		for name in self.PLOT_NAMES:
			with self.subTest(name=name), TemporaryDirectory() as directory:
				plot_dir = Path(directory) / 'img'
				plot_dir.mkdir()
				policy = plot_dir / name
				policy.write_bytes(self.POLICY)

				result = self.run_merge(directory, policy.relative_to(directory))

				self.assert_collision(result, policy)
				self.assertEqual(policy.read_bytes(), self.POLICY)
				self.assertEqual(list(plot_dir.iterdir()), [policy])

	def test_merge_rejects_plot_paths_linked_to_input(self):
		for link_method in ('symlink_to', 'hardlink_to'):
			with self.subTest(link_method=link_method), TemporaryDirectory() as directory:
				policy = Path(directory) / 'rules'
				policy.write_bytes(self.POLICY)
				plot_dir = Path(directory) / 'plots'
				plot_dir.mkdir()
				plot = plot_dir / 'merged_tree.png'
				getattr(plot, link_method)(policy)

				result = self.run_merge(directory, policy, '--plot-dir', str(plot_dir))

				self.assert_collision(result, plot)
				self.assertTrue(plot.samefile(policy))
				self.assertEqual(policy.read_bytes(), self.POLICY)
				self.assertEqual(list(plot_dir.iterdir()), [plot])

	def test_merge_rejects_a_file_as_the_plot_directory(self):
		with TemporaryDirectory() as directory:
			root = Path(directory)
			policy = root / 'rules'
			policy.write_bytes(self.POLICY)
			plot_file = root / 'plots'
			plot_file.write_bytes(b'existing file')

			for plot_dir in (plot_file, plot_file / 'nested'):
				with self.subTest(plot_dir=plot_dir):
					result = self.run_merge(directory, policy, '--plot-dir', str(plot_dir))

					self.assertEqual(result.returncode, 2, result.stderr)
					self.assertIn('--plot-dir must be a directory', result.stderr)
					self.assertIn(str(plot_dir), result.stderr)
					self.assertNotIn('Traceback', result.stderr)
					self.assertEqual(policy.read_bytes(), self.POLICY)
					self.assertEqual(plot_file.read_bytes(), b'existing file')
					self.assertEqual(set(root.iterdir()), {policy, plot_file})

	def test_merge_writes_both_pngs_to_the_selected_directory(self):
		with TemporaryDirectory() as directory:
			policy = Path(directory) / 'rules'
			policy.write_bytes(self.POLICY)
			plot_dir = Path(directory) / 'nested' / 'plots'

			result = self.run_merge(directory, policy, '--plot-dir', str(plot_dir))

			self.assertEqual(result.returncode, 0, result.stderr)
			self.assertEqual(policy.read_bytes(), self.POLICY)
			self.assertFalse((Path(directory) / 'img').exists())
			for name in self.PLOT_NAMES:
				with (plot_dir / name).open('rb') as plot:
					self.assertEqual(plot.read(8), b'\x89PNG\r\n\x1a\n')
