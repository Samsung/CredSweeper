import io
import logging
import os
from pathlib import Path
from typing import Sequence

from git import Repo, InvalidGitRepositoryError, NoSuchPathError, GitCommandError

from credsweeper.common.file_helpers import get_files_to_scan
from credsweeper.config.config import Config
from credsweeper.file_handler.abstract_provider import AbstractProvider
from credsweeper.file_handler.content_provider import ContentProvider
from credsweeper.file_handler.text_content_provider import TextContentProvider

logger = logging.getLogger(__name__)


class FilesProvider(AbstractProvider):
    """Provider of plain os files to be analyzed."""

    def __init__(self,
                 paths: Sequence[str | Path | io.BytesIO | tuple[str | Path, io.BytesIO]],
                 skip_ignored: bool | None = None) -> None:
        """Initialize Files Text Provider for files from 'paths'.

        Args:
            paths: list of parent paths of files to scan
                   OR tuple of path (info purpose) and io.BytesIO (reads the data from current pos)
            skip_ignored: boolean variable, Checking the directory to the list
                          of ignored directories from the gitignore file

        """
        super().__init__(paths)
        self.skip_ignored = bool(skip_ignored)
        # instance managed cache for git repo locations
        self.located_repos: dict[Path, Repo] = {}

    def _locate_repo(self, abs_path: Path) -> Repo | None:
        """Locate the nearest git repository to an absolute path.

        Walk up parent directories until a ".git" is found; the nearest
        repository wins, so nested repositories are honoured. Located
        repositories are cached so they are not loaded for each new file.

        Return:
            located Repo or None when no repository contains the path

        """
        parent_directory = abs_path.parent

        # Iterate over file path to find nearest ".git" directory
        while True:
            if parent_directory in self.located_repos:
                return self.located_repos[parent_directory]
            try:
                # The directory must have ".git" in it. If not it occurs error.
                repo = Repo(parent_directory)
            except (InvalidGitRepositoryError, NoSuchPathError):
                new_parent = parent_directory.parent
                # If we encountered root and cannot move further: no .git directory located in the entire path
                if new_parent == parent_directory:
                    return None
                parent_directory = new_parent
                continue

            # Cache already located repositories, so we would not need to load it for each new file
            self.located_repos[parent_directory] = repo
            return repo

    def is_git_ignored(self, path: str | Path) -> bool:
        """Locate nearest .git directory to the path and check if path is ignored.

        Args:
            path: path to the file or directory to check

        Return:
            True if file is ignored by git. False otherwise

        """
        # git check-ignore resolves a relative path from the repository root, not from the current directory
        abs_path = path.absolute() if isinstance(path, Path) else Path(path).absolute()
        repo = self._locate_repo(abs_path)
        if repo is None:
            return False
        # Return True if there is an ignored file in 'path' and False if any.
        return bool(repo.ignored(abs_path))

    @staticmethod
    def _is_plain_path(abs_path: Path) -> bool:
        """Check whether git returns this path verbatim from check-ignore.

        Git C-quotes unusual output paths (GitPython strips the quotes but
        leaves octal escapes), e.g. non-ASCII names come back as
        ``caf\\303\\251.log`` and no longer match the input path. Such paths
        must keep the per-file check, whose boolean result is unaffected.

        """
        text = str(abs_path)
        if '"' in text:
            return False
        if os.name != "nt" and "\\" in text:
            return False
        return all(32 <= ord(character) <= 126 for character in text)

    def _ignored_in_repo(self, repo: Repo, abs_paths: list[Path]) -> set[Path]:
        """Return the subset of abs_paths ignored by repo, in one batched call for plain paths."""
        plain: list[Path] = []
        fallback: list[Path] = []
        for abs_path in abs_paths:
            (plain if self._is_plain_path(abs_path) else fallback).append(abs_path)

        ignored: set[Path] = set()
        if plain:
            entries: list[str] | None = None
            try:
                # same Repo.ignored(*paths) form, with the same absolute-path form, as the per-file check
                entries = repo.ignored(*plain)
            except GitCommandError:
                entries = None
            if entries is None:
                fallback.extend(plain)
            else:
                lookup: dict[str, Path] = {}
                for abs_path in plain:
                    lookup[str(abs_path)] = abs_path
                    lookup[abs_path.as_posix()] = abs_path
                    lookup[str(abs_path).replace("\\", "/")] = abs_path
                matched: set[Path] = set()
                unmatched = False
                for entry in entries:
                    entry = entry.removesuffix("\r")
                    if not entry:
                        continue
                    hit = lookup.get(entry)
                    if hit is None:
                        hit = lookup.get(entry.replace("\\", "/"))
                    if hit is None:
                        hit = lookup.get(entry.replace("/", "\\"))
                    if hit is None:
                        # git echoed a path we cannot map back: redo this repo per-file to stay exact
                        unmatched = True
                        break
                    matched.add(hit)
                if unmatched:
                    fallback.extend(plain)
                else:
                    ignored.update(matched)

        for abs_path in fallback:
            if bool(repo.ignored(abs_path)):
                ignored.add(abs_path)
        return ignored

    def _ignored_paths(self, paths: Sequence[str | Path]) -> set[Path]:
        """Return absolute paths among paths that git ignores, one check-ignore call per repository."""
        groups: dict[int, tuple[Repo, list[Path]]] = {}
        # batch-local parent -> repo cache: many files share a directory, and re-walking
        # (with failed Repo() probes) for each would dominate once git calls are batched.
        # Local to this call, so is_git_ignored() across calls keeps its original behaviour.
        resolved: dict[Path, Repo | None] = {}
        for path in paths:
            abs_path = path.absolute() if isinstance(path, Path) else Path(path).absolute()
            parent = abs_path.parent
            if parent in resolved:
                repo = resolved[parent]
            else:
                repo = self._locate_repo(abs_path)
                resolved[parent] = repo
            if repo is None:
                continue
            group = groups.get(id(repo))
            if group is None:
                groups[id(repo)] = (repo, [abs_path])
            else:
                group[1].append(abs_path)

        ignored: set[Path] = set()
        for repo, group_paths in groups.values():
            ignored.update(self._ignored_in_repo(repo, group_paths))
        return ignored

    def get_scannable_files(self, config: Config) -> Sequence[ContentProvider]:
        """Get list of full text file object for analysis of files with parent paths from "paths".

        Args:
            config: dict of credsweeper configuration

        Return:
            preprocessed file objects for analysis

        """
        content_provider_list: list[ContentProvider] = []
        for path in self.paths:
            if isinstance(path, (str, Path)):
                all_files = get_files_to_scan(config, path)
                if self.skip_ignored:
                    ignored = self._ignored_paths(all_files)
                    if ignored:
                        all_files = [
                            x for x in all_files
                            if (x.absolute() if isinstance(x, Path) else Path(x).absolute()) not in ignored
                        ]
                # extend with all files except git ignored if configured
                content_provider_list.extend(TextContentProvider(x) for x in all_files)
            elif isinstance(path, io.BytesIO):
                content_provider_list.append(TextContentProvider((":stream:", path)))
            elif isinstance(path, tuple) and (isinstance(path[0], (str, Path))) and isinstance(path[1], io.BytesIO):
                # suppose, all the files must be scanned
                content_provider_list.append(TextContentProvider(path))
            else:
                logger.error("Unknown path type: %s", path)

        return content_provider_list
