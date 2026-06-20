from __future__ import annotations

import argparse
import collections
import glob
import os
import re
import string
import sys

from typing import Literal

import tabulate


class StraceTreePrinter:
    CHILD_PID_RE = r'^(clone|clone3|fork|vfork)\(.+? = ([1-9]\d*)$'
    EXIT_STATUS_RE = r'^(exit|exit_group)\((\d+)\)'
    KILLED_RE = r'^\+\+\+ killed by ([A-Z0-9_]+)(?: .*)? \+\+\+$'
    RESUMED_RE = r'^<\.\.\. \w+ resumed>(.*)$'
    STDOUT_WRITE_RE = r'^(?:write|writev|pwrite\d*|pwritev\d*)\(1,'
    STDERR_WRITE_RE = r'^(?:write|writev|pwrite\d*|pwritev\d*)\(2,'

    SIMPLE_ESCAPES = {
        'a': '\a', 'b': '\b', 'f': '\f', 'n': '\n',
        'r': '\r', 't': '\t', 'v': '\v', '"': '"', '\\': '\\',
    }

    INHERITED_MARK = '!'
    UNFINISHED_MARK = '<unfinished ...>'
    EXIT_STATUS_UNKNOWN = '?'
    NO_PARENT = '?'  # sentinel for a pid whose parent is unknown (e.g. the root)

    def __init__(self, *, root_path: str, prefix: str) -> None:
        self.root_path = root_path
        self.prefix = prefix

        self.argvs: dict[int, list[str]] = {}
        self.calls: dict[int, str] = {}
        self.child_pids: set[int] = set()
        self.childs: dict[int, list[int]] = collections.defaultdict(list)
        self.data: list[tuple[str, str, str, str, int | Literal['?'], str, str, int | str, str]] = []
        self.envps: dict[int, list[str]] = {}
        self.exit_statuses: dict[int, int | str] = {}
        self.first_entries: dict[int, str] = {}
        self.last_entries: dict[int, str] = {}
        self.parents: dict[int, int | Literal['?']] = {}
        self.pathnames: dict[int, str] = {}
        self.pids_that_wrote_to_stderr: set[int] = set()
        self.pids_that_wrote_to_stdout: set[int] = set()
        self.pids_with_missing_info: set[int] = set()
        self.pids: set[int] = set()

    def run(self) -> None:
        globbing_pathname = f'{glob.escape(os.path.join(self.root_path, self.prefix))}.*'

        for file in glob.iglob(globbing_pathname):
            suffix = file.rsplit('.', maxsplit=1)[-1]

            # Skip our own PREFIX.PID.envp dumps and any other non-log file
            # that the glob happens to match.
            if not suffix.isdigit():
                continue

            pid = int(suffix)

            try:
                f = open(file, encoding='utf-8', errors='surrogateescape')
            except OSError as e:
                print(f'Warning: could not read {file}: {e}', file=sys.stderr)
                continue

            self.pids.add(pid)

            with f:
                pending_prefix: str | None = None

                for raw_line in f:
                    raw_line = raw_line.rstrip()

                    if not raw_line:
                        continue

                    # Check if the line starts with a timestamp
                    parts = raw_line.split(maxsplit=1)
                    if re.match(r'^\d+:\d+:\d+(?:\.\d+)?$|^\d+\.\d+$', parts[0]):
                        timestamp = parts[0]
                        line = parts[1] if len(parts) > 1 else ''
                    else:
                        timestamp = '?'
                        line = raw_line

                    if pid not in self.first_entries:
                        self.first_entries[pid] = timestamp

                    self.last_entries[pid] = timestamp

                    # strace splits an interrupted syscall into an
                    # "<unfinished ...>" line and a "<... name resumed>" line.
                    # Stitch them back into a single line before parsing.
                    if line.endswith(self.UNFINISHED_MARK):
                        pending_prefix = line[:-len(self.UNFINISHED_MARK)].rstrip()
                        continue

                    resumed_match = re.match(self.RESUMED_RE, line)
                    if resumed_match:
                        if pending_prefix is None:
                            continue
                        line = pending_prefix + resumed_match[1]
                        pending_prefix = None

                    if re.match(self.STDOUT_WRITE_RE, line):
                        self.pids_that_wrote_to_stdout.add(pid)
                        continue

                    if re.match(self.STDERR_WRITE_RE, line):
                        self.pids_that_wrote_to_stderr.add(pid)
                        continue

                    command = self.parse_execve(line)
                    if command:
                        self.pathnames[pid], self.argvs[pid], self.envps[pid] = command
                        continue

                    exit_status_match = re.search(self.EXIT_STATUS_RE, line)
                    if exit_status_match:
                        self.exit_statuses[pid] = int(exit_status_match[2])
                        continue

                    killed_match = re.search(self.KILLED_RE, line)
                    if killed_match:
                        self.exit_statuses[pid] = killed_match[1]
                        continue

                    child_pid_match = re.search(self.CHILD_PID_RE, line)
                    if child_pid_match:
                        child_pid = int(child_pid_match[2])
                        self.childs[pid].append(child_pid)
                        self.parents[child_pid] = pid
                        self.calls[child_pid] = child_pid_match[1]
                        self.child_pids.add(child_pid)
                        continue

        all_pids = self.pids | self.child_pids
        for pid in all_pids:
            if pid not in self.exit_statuses:
                self.exit_statuses[pid] = self.EXIT_STATUS_UNKNOWN
            self.first_entries.setdefault(pid, '?')
            self.last_entries.setdefault(pid, '?')
            if pid not in self.calls:
                self.calls[pid] = '?'
            self.parents.setdefault(pid, self.NO_PARENT)

        if not self.pids:
            raise Exception(f"No log files found matching prefix '{self.prefix}' in '{self.root_path}'.")

        root_pids = self.pids - self.child_pids

        if len(root_pids) != 1:
            raise Exception(f'Expected exactly one root pid, got: {root_pids}. Log files from two strace runs may be getting mixed.')

        self.root_pid = root_pids.pop()

        if self.root_pid in self.pathnames:
            self.calls[self.root_pid] = 'execve'
        else:
            # strace was run with --attach
            self.pathnames[self.root_pid] = '?'
            self.argvs[self.root_pid] = ['?']
            self.calls[self.root_pid] = '?'

        self.parents[self.root_pid] = self.NO_PARENT

        # A pid with no execve inherits its command from the nearest ancestor
        # that has one. The root has no ancestor, so it is given '?' above and
        # is excluded here (it now has a pathname).
        self.pids_with_missing_info = all_pids - self.pathnames.keys()

        for node in self.pids_with_missing_info:
            self.add_missing_info(node)

    def print_table(self) -> None:
        self.fill_table(self.root_pid)

        tabulate.PRESERVE_WHITESPACE = True
        try:
            tabulated_data = tabulate.tabulate(
                self.data,
                headers=[
                    'Log',
                    'Call',
                    'First entry',
                    'Last entry',
                    'PPID',
                    'Pathname',
                    'Output',
                    'Exit',
                    'Argv',
                ]
            )
        finally:
            tabulate.PRESERVE_WHITESPACE = False

        print(tabulated_data)

    def add_missing_info(self, node: int) -> None:
        elder_parent = self.find_elder_parent(node)
        self.pathnames[node] = self.pathnames[elder_parent]
        self.argvs[node] = self.argvs[elder_parent]

    def fill_table(self, node: int, level: int = 1) -> None:
        self.data.clear()

        visited: set[int] = set()
        stack = [(node, level)]

        while stack:
            current, current_level = stack.pop()

            if current in visited:
                continue
            visited.add(current)

            padding = ' ' * (current_level - 1) * 4

            exit_status = self.exit_statuses[current]

            log = f'{self.prefix}.{current}'

            call = self.calls[current]
            first_entry = self.first_entries[current]
            last_entry = self.last_entries[current]

            parent = self.parents[current]

            stdout = 'out' if current in self.pids_that_wrote_to_stdout else '   '
            stderr = 'err' if current in self.pids_that_wrote_to_stderr else '   '
            output = f'{stdout} {stderr}'

            pathname = self.pathnames[current]
            if current in self.pids_with_missing_info:
                pathname += f' {self.INHERITED_MARK}'

            argv = ' '.join(self.argvs[current])
            if current in self.pids_with_missing_info:
                argv += f' {self.INHERITED_MARK}'

            formatted_argv = padding + argv

            self.data.append(
                (
                    log,
                    call,
                    first_entry,
                    last_entry,
                    parent,
                    pathname,
                    output,
                    exit_status,
                    formatted_argv,
                )
            )

            # Push children in reverse so they are popped in original order,
            # producing the same pre-order traversal as a recursive walk.
            for child in reversed(self.childs[current]):
                stack.append((child, current_level + 1))

    def find_elder_parent(self, node: int) -> int:
        parent = self.parents.get(node, self.NO_PARENT)
        visited = {node}

        while parent != self.NO_PARENT and parent not in visited:
            if parent in self.pathnames and parent not in self.pids_with_missing_info:
                return parent
            visited.add(parent)
            parent = self.parents.get(parent, self.NO_PARENT)

        return self.root_pid

    @classmethod
    def parse_execve(cls, line: str) -> tuple[str, list[str], list[str]] | None:
        if line.startswith('execveat('):
            prefix = 'execveat('
            pathname_idx = 1
            argv_idx = 2
            envp_idx = 3
        elif line.startswith('execve('):
            prefix = 'execve('
            pathname_idx = 0
            argv_idx = 1
            envp_idx = 2
        else:
            return None

        arguments_start = len(prefix)
        arguments_end = cls.find_syscall_arguments_end(line, arguments_start)

        if arguments_end is None or not line[arguments_end + 1:].startswith(' = 0'):
            return None

        arguments = line[arguments_start:arguments_end]
        parts = cls.split_top_level(arguments)

        if len(parts) <= max(pathname_idx, argv_idx, envp_idx):
            return None

        pathname = cls.parse_strace_string(parts[pathname_idx])
        argv = cls.parse_strace_string_list(parts[argv_idx])
        envp = cls.parse_strace_string_list(parts[envp_idx])

        return pathname, argv, envp

    @classmethod
    def find_syscall_arguments_end(cls, line: str, start: int) -> int | None:
        bracket_level = 0
        escaped = False
        in_string = False

        for index in range(start, len(line)):
            char = line[index]

            if in_string:
                if escaped:
                    escaped = False
                elif char == '\\':
                    escaped = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char == '[':
                bracket_level += 1
            elif char == ']':
                bracket_level -= 1
            elif char == ')' and bracket_level == 0:
                return index

        return None

    @classmethod
    def split_top_level(cls, text: str) -> list[str]:
        parts = []
        start = 0
        bracket_level = 0
        escaped = False
        in_string = False

        for index, char in enumerate(text):
            if in_string:
                if escaped:
                    escaped = False
                elif char == '\\':
                    escaped = True
                elif char == '"':
                    in_string = False
            elif char == '"':
                in_string = True
            elif char == '[':
                bracket_level += 1
            elif char == ']':
                bracket_level -= 1
            elif char == ',' and bracket_level == 0:
                parts.append(text[start:index].strip())
                start = index + 1

        parts.append(text[start:].strip())

        return parts

    @classmethod
    def parse_strace_string(cls, text: str) -> str:
        text = text.strip()

        if not text.startswith('"'):
            return text

        value, _ = cls.parse_quoted_string_at(text, 0)

        return value

    @classmethod
    def parse_strace_string_list(cls, text: str) -> list[str]:
        values = []
        index = 0

        while index < len(text):
            if text[index] == '"':
                value, index = cls.parse_quoted_string_at(text, index)
                values.append(value)
            else:
                index += 1

        return values

    @classmethod
    def parse_quoted_string_at(cls, text: str, start: int) -> tuple[str, int]:
        index = start + 1
        escaped = False
        raw_chars = []

        while index < len(text):
            char = text[index]

            if escaped:
                raw_chars.append('\\')
                raw_chars.append(char)
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                return cls.decode_escapes(''.join(raw_chars)), index + 1
            else:
                raw_chars.append(char)

            index += 1

        if escaped:
            raw_chars.append('\\')

        return cls.decode_escapes(''.join(raw_chars)), index

    @classmethod
    def decode_escapes(cls, text: str) -> str:
        decoded = bytearray()
        index = 0

        while index < len(text):
            char = text[index]

            if char != '\\':
                decoded.extend(char.encode('utf-8', errors='surrogateescape'))
                index += 1
                continue

            index += 1

            if index == len(text):
                decoded.append(ord('\\'))
                break

            escaped = text[index]

            if escaped in '01234567':
                digits = [escaped]
                index += 1

                while index < len(text) and len(digits) < 3 and text[index] in '01234567':
                    digits.append(text[index])
                    index += 1

                decoded.append(int(''.join(digits), 8) & 0xff)
                continue

            if escaped == 'x':
                digits = []
                index += 1

                while index < len(text) and len(digits) < 2 and text[index] in string.hexdigits:
                    digits.append(text[index])
                    index += 1

                if digits:
                    decoded.append(int(''.join(digits), 16))
                else:
                    decoded.append(ord('x'))

                continue

            replacement = cls.SIMPLE_ESCAPES.get(escaped, escaped)
            decoded.extend(replacement.encode('utf-8', errors='surrogateescape'))
            index += 1

        return decoded.decode('utf-8', errors='surrogateescape')

    def write_envp_files(self) -> None:
        for pid, envp in self.envps.items():
            path = os.path.join(self.root_path, f'{self.prefix}.{pid}.envp')
            with open(path, 'w', encoding='utf-8', errors='surrogateescape') as f:
                for var in envp:
                    f.write(f'{var}\n')


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument('--prefix', default='output')
    parser.add_argument('--root-path', default=os.getcwd())

    args = parser.parse_args()

    stp = StraceTreePrinter(prefix=args.prefix, root_path=args.root_path)
    stp.run()
    stp.write_envp_files()
    stp.print_table()

    return 0
