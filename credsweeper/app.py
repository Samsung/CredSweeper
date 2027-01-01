import contextlib
import ctypes
import json
import logging
import multiprocessing
import queue
import signal
import threading
import time
import warnings
from logging.handlers import QueueHandler
from multiprocessing.context import SpawnContext
from pathlib import Path
from typing import TYPE_CHECKING, Any, Sequence, Callable

from colorama import Style

from credsweeper.common.constants import Severity, ThresholdPreset, DiffRowType, DEFAULT_ENCODING, Confidence, \
    FIND_BY_EXT_RULE
from credsweeper.common.file_helpers import should_find_by_extension
from credsweeper.config.config import Config
from credsweeper.credentials.candidate import Candidate
from credsweeper.credentials.candidate_key import CandidateKey
from credsweeper.credentials.credential_manager import CredentialManager
from credsweeper.file_handler.abstract_provider import AbstractProvider
from credsweeper.file_handler.content_provider import ContentProvider
from credsweeper.logger import TRACE
from credsweeper.paths import DEFAULT_CONFIG_PATH, DEFAULT_RULES_PATH
from credsweeper.scanner.scanner import Scanner
from credsweeper.utils.util import Util

if TYPE_CHECKING:
    # Heavy: deep scanner pulls in dozens of format scanners; the ML
    # validator pulls in onnxruntime/numpy. Both are imported lazily
    # at first use (see the deep_scanner/ml_validator properties).
    from credsweeper.deep_scanner.deep_scanner import DeepScanner
    from credsweeper.ml_model.ml_validator import MlValidator

logger = logging.getLogger(__name__)


class CredSweeper:
    """Advanced credential analyzer base class.

    Parameters:
        credential_manager: CredSweeper credential manager object
        scanner: CredSweeper scanner object
        pool_count: number of pools used to run multiprocessing scanning
        config: dictionary variable, stores analyzer features
        json_filename: string variable, credential candidates export filename

    """

    def __init__(
            self,  #
            rules_path: str | Path | None = None,  #
            config_path: str | Path | None = None,  #
            json_filename: str | Path | None = None,  #
            xlsx_filename: str | Path | None = None,  #
            stdout: bool = False,  #
            color: bool = False,  #
            hashed: bool = False,  #
            subtext: bool = False,  #
            sort_output: bool = False,  #
            use_filters: bool = True,  #
            pool_count: int = 1,  #
            ml_batch_size: int | None = None,  #
            ml_threshold: int | float | ThresholdPreset = ThresholdPreset.medium,  #
            ml_config: str | Path | None = None,  #
            ml_model: str | Path | None = None,  #
            ml_providers: str | None = None,  #
            ml_threads_limit: int | None = None,  #
            find_by_ext: bool = False,  #
            pedantic: bool = False,  #
            depth: int = 0,  #
            doc: bool = False,  #
            severity: Severity | str = Severity.INFO,  #
            confidence: Confidence | str = Confidence.WEAK,  #
            size_limit: str | None = None,  #
            time_limit: float | None = None,  #
            exclude_lines: list[str] | None = None,  #
            exclude_values: list[str] | None = None,  #
            thrifty: bool = False,  #
            log_level: str | None = None,  #
            rule_path: str | Path | None = None,  # deprecated alias of rules_path - todo: remove in next versions
    ) -> None:
        """Initialize Advanced credential scanner.

        Args:
            rules_path: optional str variable, path of rules config file
                validation was the grained candidate model on machine learning
            config_path: optional str variable, path of CredSweeper config file
                default built-in config is used if None
            json_filename: optional string variable, path to save result to json
            xlsx_filename: optional string variable, path to save result to xlsx
            stdout: print results to stdout
            color: print concise results to stdout with colorization
            hashed: use hash of line, value and variable instead plain text
            subtext: use subtext of line near variable-value like it performed in ML
            use_filters: boolean variable, specifying the need of rule filters
            pool_count: int value, number of parallel processes to use
            ml_batch_size: int value, size of the batch for model inference
            ml_threshold: float or string value to specify threshold for the ml model
            ml_config: str or Path to set custom config of ml model
            ml_model: str or Path to set custom ml model
            ml_providers: str - comma separated list with providers
            ml_threads_limit: int | None - throttling prevention limit
            find_by_ext: boolean - files will be reported by extension
            pedantic: boolean - scan all files
            depth: int - how deep container files will be scanned
            doc: boolean - document-specific scanning
            severity: Severity - minimum severity level of rule
            confidence: Confidence - minimum confidence level of rule
            size_limit: optional string integer or human-readable format to skip oversize files
            time_limit: optional positive float value to limit scan time per file
            exclude_lines: lines to omit in scan. Will be added to the lines already in config
            exclude_values: values to omit in scan. Will be added to the values already in config
            thrifty: free provider resources after scan to reduce memory consumption
            log_level: str - level for pool initializer according logging levels (UPPERCASE)

        """
        self.pool_count: int = max(1, int(pool_count))
        if not (_severity := Severity.get(severity)):
            raise RuntimeError(f"Severity level provided: {severity}"
                               f" -- must be one of: {' | '.join([i.value for i in Severity])}")
        if not (_confidence := Confidence.get(confidence)):
            raise RuntimeError(f"Confidence level provided: {confidence}"
                               f" -- must be one of: {' | '.join([i.value for i in Confidence])}")
        if rule_path is not None:
            # todo: remove the warning in next versions
            warnings.warn("'rule_path' is deprecated and will be removed, use 'rules_path'",
                          DeprecationWarning,
                          stacklevel=2)
            if rules_path is not None:
                raise TypeError("'rule_path' and 'rules_path' cannot be used together")
            rules_path = rule_path
        config_dict = self._get_config_dict(config_path=Path(config_path) if config_path else DEFAULT_CONFIG_PATH,
                                            use_filters=use_filters,
                                            find_by_ext=find_by_ext,
                                            pedantic=pedantic,
                                            depth=depth,
                                            doc=doc,
                                            severity=_severity,
                                            confidence=_confidence,
                                            size_limit=size_limit,
                                            exclude_lines=exclude_lines,
                                            exclude_values=exclude_values)
        self.config = Config(config_dict)
        self.scanner = Scanner(self.config, Path(rules_path) if rules_path else DEFAULT_RULES_PATH)
        self.__deep_scanner: "DeepScanner | None" = None
        self.credential_manager = CredentialManager()
        self.json_filename: str | Path | None = json_filename
        self.xlsx_filename: str | Path | None = xlsx_filename
        self.stdout = stdout
        self.color = color
        self.hashed = hashed
        self.subtext = subtext
        self.sort_output = sort_output
        self.ml_batch_size = ml_batch_size if ml_batch_size and 0 < ml_batch_size else 16
        self.ml_threshold = ml_threshold
        self.ml_config = ml_config
        self.ml_model = ml_model
        self.ml_providers = ml_providers
        self.ml_threads_limit = ml_threads_limit
        self.thrifty = thrifty
        self.time_limit = time_limit
        self.log_level = log_level
        self.__log_queue: queue.Queue | None = None
        self.__progress_queue: queue.Queue | None = None
        self.__ml_validator: "MlValidator | None" = None

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    @staticmethod
    def _get_config_dict(
            config_path: Path,  #
            use_filters: bool,  #
            find_by_ext: bool,  #
            pedantic: bool,  #
            depth: int,  #
            doc: bool,  #
            severity: Severity,  #
            confidence: Confidence,  #
            size_limit: str | None,  #
            exclude_lines: list[str] | None,  #
            exclude_values: list[str] | None,  #
    ) -> dict[str, Any]:
        config_dict = Util.json_load(config_path)
        config_dict["use_filters"] = use_filters
        config_dict["find_by_ext"] = find_by_ext
        config_dict["size_limit"] = size_limit
        config_dict["pedantic"] = pedantic
        config_dict["depth"] = depth
        config_dict["doc"] = doc
        config_dict["severity"] = severity.value
        config_dict["confidence"] = confidence.value

        if exclude_lines is not None:
            config_dict["exclude"]["lines"] = config_dict["exclude"].get("lines", []) + exclude_lines
        if exclude_values is not None:
            config_dict["exclude"]["values"] = config_dict["exclude"].get("values", []) + exclude_values

        return config_dict  # type: ignore

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def _use_ml_validation(self) -> bool:
        if isinstance(self.ml_threshold, int) and 0 == self.ml_threshold:
            logger.info("ML validation is disabled")
            return False
        if not self.credential_manager.candidates:
            logger.info("Skip ML validation because no candidates were found")
            return False
        for i in self.credential_manager.candidates:
            if i.use_ml:
                # any() or all() is not used to speedup
                return True
        logger.info("Skip ML validation because no candidates support it")
        return False

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    @property
    def deep_scanner(self) -> "DeepScanner":
        """deep_scanner getter: construct lazily, only when depth/doc scanning is needed"""
        if getattr(self, "_CredSweeper__deep_scanner", None) is None:
            from credsweeper.deep_scanner.deep_scanner import DeepScanner
            self.__deep_scanner = DeepScanner(self.config, self.scanner)
        return self.__deep_scanner  # type: ignore[return-value]

    @deep_scanner.setter
    def deep_scanner(self, value: "DeepScanner | None") -> None:
        self.__deep_scanner = value

    @property
    def ml_validator(self) -> "MlValidator":
        """ml_validator getter"""
        if not self.__ml_validator:
            from credsweeper.ml_model.ml_validator import MlValidator
            self.__ml_validator = MlValidator(
                threshold=self.ml_threshold,  #
                ml_config=self.ml_config,  #
                ml_model=self.ml_model,  #
                ml_providers=self.ml_providers,  #
                ml_threads_limit=self.ml_threads_limit,  #
            )
        if not self.__ml_validator:
            raise RuntimeError("MlValidator was not initialized!")
        return self.__ml_validator

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def run(
            self,  #
            content_provider: AbstractProvider,  #
            progress_callback: Callable[[str, int, int], None] | None = None,  #
    ) -> int:
        """Run an analysis of 'content_provider' object.

        Args:
            content_provider: path objects to scan
            progress_callback: callback function for progress

        """
        _empty_list: Sequence[ContentProvider] = []
        file_extractors = content_provider.get_scannable_files(self.config) if content_provider else _empty_list
        if not file_extractors:
            logger.info("No scannable targets for %s paths", len(content_provider.paths))
            return 0
        self.scan(file_extractors, progress_callback)
        self.post_processing(progress_callback)
        # PatchesProvider has the attribute. Circular import error appears with using the isinstance
        change_type = content_provider.change_type if hasattr(content_provider, "change_type") else None
        self.export_results(change_type)
        return self.credential_manager.len_credentials()

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def scan(
            self,  #
            content_providers: Sequence[ContentProvider],  #
            progress_callback: Callable[[str, int, int], None] | None,  #
    ) -> None:
        """Run scanning of files from an argument "content_providers".

        Args:
            content_providers: file objects to scan
            progress_callback: callback function for progress

        """
        if 1 < self.pool_count and 1 < len(content_providers):
            self.multi_jobs_scan(content_providers, progress_callback)
        else:
            self.single_job_scan(content_providers, progress_callback)

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def single_job_scan(
            self,  #
            content_providers: Sequence[ContentProvider],  #
            progress_callback: Callable[[str, int, int], None] | None,  #
    ) -> None:
        """Performs scan in main thread"""
        logger.info("Scan for %s providers", len(content_providers))
        total = len(content_providers)
        if progress_callback:
            progress_callback(" file", 0, total)
        for n, provider in enumerate(content_providers, start=1):
            if self.time_limit:
                provider_candidates = CredSweeper.scan_time_limit(self.file_scan, provider, self.time_limit)
            else:
                provider_candidates = self.file_scan(provider)
            self.credential_manager.extend_credentials(provider_candidates)
            if self.thrifty:
                provider.free()
            if progress_callback:
                progress_callback(" file", n, total)
        logger.info("Completed: processed %s providers with %s candidates", total,
                    self.credential_manager.len_credentials())

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    @staticmethod
    def _pool_initializer(log_queue: queue.Queue, log_config: dict[str, int]) -> None:
        """Ignore SIGINT in child processes and mirror the parent's logging configuration."""
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        logging.addLevelName(TRACE, "TRACE")
        # SILENCE means - no log should be produced with the level
        root = logging.getLogger()
        for handler in root.handlers[:]:
            root.removeHandler(handler)
        root.addHandler(QueueHandler(log_queue))
        for name, level in log_config.items():
            logging.getLogger(name).setLevel(level)

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def multi_jobs_scan(
            self,  #
            content_providers: Sequence[ContentProvider],  #
            progress_callback: Callable[[str, int, int], None] | None,  #
    ) -> None:
        """Performs scan with multiple jobs"""
        len_providers = len(content_providers)
        pool_count = min(self.pool_count, len_providers)
        logger.info("Scan in %s processes for %s providers", pool_count, len_providers)
        ctx = multiprocessing.get_context("spawn")
        with ctx.Manager() as ctx_manager:
            if progress_callback:
                self.__progress_queue = ctx_manager.Queue()

                def progress_loop(progress_queue: queue.Queue, total_providers: int) -> None:
                    total = 0
                    while True:
                        with contextlib.suppress(queue.Empty):
                            delta = progress_queue.get(timeout=1)
                            if delta is None:
                                break
                            total += delta
                            progress_callback(" file", total, total_providers)

                progress_thread = threading.Thread(
                    target=progress_loop,
                    args=(self.__progress_queue, len_providers),
                    daemon=True,
                )
                progress_thread.start()
            else:
                self.__progress_queue = None
                progress_thread = None

            def log_relay(log_queue: queue.Queue) -> None:
                while True:
                    with contextlib.suppress(queue.Empty, BrokenPipeError):
                        record = log_queue.get(timeout=1)
                        if record is None:
                            break
                        logging.getLogger(record.name).handle(record)

            self.__log_queue = ctx_manager.Queue()
            log_thread = threading.Thread(target=log_relay, args=(self.__log_queue,), daemon=True)  # yapf: disable
            log_thread.start()

            try:
                self._pool_scan(ctx, pool_count, content_providers)
            finally:
                with contextlib.suppress(EOFError, OSError):
                    self.__log_queue.put(None)
                log_thread.join(timeout=1)
                if self.__progress_queue:
                    with contextlib.suppress(EOFError, OSError):
                        self.__progress_queue.put(None)
                if progress_thread:
                    progress_thread.join(timeout=1)
                    self.__progress_queue = None

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def _pool_scan(self, ctx: SpawnContext, pool_count: int, content_providers: Sequence[ContentProvider]) -> None:
        """Auxiliary method to scan content providers with inner try-except block"""
        log_config = {
            x: y.level
            for x, y in logging.Logger.manager.loggerDict.items()
            if (isinstance(y, logging.Logger) and logging.NOTSET != y.level)
        }
        log_config[''] = logging.getLogger().level

        pool = ctx.Pool(
            processes=pool_count,
            initializer=CredSweeper._pool_initializer,
            initargs=(self.__log_queue, log_config),
        )
        try:
            for scan_results in pool.imap_unordered(self.files_scan,
                                                    (content_providers[x::pool_count] for x in range(pool_count))):
                self.credential_manager.extend_credentials(scan_results)
        except KeyboardInterrupt:
            logger.warning("Interrupted")
            pool.terminate()
            raise
        except Exception as exc:  # pylint: disable=broad-exception-caught
            logger.critical("%s", exc)
            pool.terminate()
            raise
        else:
            pool.close()
        finally:
            pool.join()

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def files_scan(self, content_providers: Sequence[ContentProvider]) -> list[Candidate]:
        """Auxiliary method for scan one sequence from pool in multiprocessing"""
        candidates: list[Candidate] = []
        for provider in content_providers:
            if self.__progress_queue:
                self.__progress_queue.put(1)
            if self.time_limit:
                provider_candidates = CredSweeper.scan_time_limit(self.file_scan, provider, self.time_limit)
            else:
                provider_candidates = self.file_scan(provider)
            candidates.extend(provider_candidates)
            if self.thrifty:
                provider.free()
        logger.info("Completed: processed %s providers with %s candidates", len(content_providers), len(candidates))
        return candidates

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def file_scan(self, content_provider: ContentProvider) -> list[Candidate]:
        """Run scanning of file from 'file_provider'.

        Args:
            content_provider: content provider object to scan

        Return:
            list of credential candidates from scanned file

        """
        candidates: list[Candidate] = []
        start_time = time.perf_counter()
        logger.debug("Started scanning file: %s %s", content_provider.file_path, content_provider.info)

        if should_find_by_extension(self.config, content_provider.file_type):
            # Skip the file scanning and create fake candidate because the extension is suspicious
            dummy_candidate = Candidate.get_dummy_candidate(self.config, content_provider.file_path,
                                                            content_provider.file_type, content_provider.info,
                                                            FIND_BY_EXT_RULE)
            candidates.append(dummy_candidate)
        else:
            if self.config.depth or self.config.doc:
                # deep scan with possible data representation
                candidates = self.deep_scanner.scan(content_provider, self.config.depth, self.config.size_limit)
            else:
                if content_provider.file_type not in self.config.exclude_containers:
                    # Regular file scanning
                    candidates = self.scanner.scan(content_provider)

        logger.debug("Finished scanning file: %s %s (%s sec)", content_provider.file_path, content_provider.info,
                     time.perf_counter() - start_time)
        # finally return result from 'file_scan'
        return candidates

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def post_processing(self, progress_callback: Callable[[str, int, int], None] | None) -> None:
        """Machine learning validation for received credential candidates."""
        if purged := self.credential_manager.purge_duplicates():
            logger.debug("Purged %s duplicates", purged)
        if self._use_ml_validation():
            logger.debug("Grouping %s candidates", len(self.credential_manager.candidates))
            new_cred_list: list[Candidate] = []
            cred_groups = self.credential_manager.group_credentials()
            ml_cred_groups: list[tuple[CandidateKey, list[Candidate]]] = []
            for group_key, group_candidates in cred_groups.items():
                # Analyze with ML if any candidate in group require ML
                for candidate in group_candidates:
                    if candidate.use_ml:
                        ml_cred_groups.append((group_key, group_candidates))
                        break
                else:
                    # all candidates do not require ML
                    new_cred_list.extend(group_candidates)

            # prevent extra ml_validator creation if ml_cred_groups is empty
            if ml_cred_groups:
                logger.info("Run ML Validation for %s groups", len(ml_cred_groups))
                is_cred, probability = self.ml_validator.validate_groups(ml_cred_groups, self.ml_batch_size,
                                                                         progress_callback)
                for i, (_, group_candidates) in enumerate(ml_cred_groups):
                    for candidate in group_candidates:
                        if candidate.use_ml:
                            if is_cred[i]:
                                candidate.ml_probability = probability[i]
                                new_cred_list.append(candidate)
                        else:
                            new_cred_list.append(candidate)
            else:
                logger.info("Skipping ML validation due not applicable")

            self.credential_manager.set_credentials(new_cred_list)

    # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # # #

    def export_results(self, change_type: DiffRowType | None = None) -> None:
        """
        Save credential candidates to json file or print them to a console.

        Args:
            change_type: flag to know which file should be created for a patch
        """

        credentials = self.credential_manager.get_credentials()

        logger.info("Exporting %s credentials", len(credentials))

        if self.sort_output:
            credentials.sort(key=lambda x: (  #
                x.line_data_list[0].path,  #
                x.line_data_list[0].line_num,  #
                x.severity,  #
                x.confidence,  #
                x.rule_name,  #
                x.line_data_list[0].value_start,  #
                x.line_data_list[0].value_end  #
            ))

        if self.json_filename:
            json_path = Path(self.json_filename)
            if isinstance(change_type, DiffRowType):
                # add suffix for appropriated reports to create two files for the patch scan
                json_path = json_path.with_suffix(f".{change_type.value}{json_path.suffix}")
            with open(json_path, 'w', encoding=DEFAULT_ENCODING) as f:
                # use the approach to reduce total memory usage in case of huge data
                first_item = True
                f.write('[\n')
                for credential in credentials:
                    if first_item:
                        first_item = False
                    else:
                        f.write(",\n")
                    f.write(json.dumps(credential.to_json(hashed=self.hashed, subtext=self.subtext), indent=4))
                f.write("\n]")

        if self.xlsx_filename:
            import pandas as pd  # local: heavy, only needed for xlsx export
            data_list = []
            for credential in credentials:
                data_list.extend(credential.to_dict_list(hashed=self.hashed, subtext=self.subtext))
            df = pd.DataFrame(data=data_list)
            if isinstance(change_type, DiffRowType):
                if Path(self.xlsx_filename).exists():
                    with pd.ExcelWriter(self.xlsx_filename, mode='a', engine="openpyxl",
                                        if_sheet_exists="replace") as writer:
                        df.to_excel(writer, sheet_name=change_type.value, index=False)
                else:
                    df.to_excel(self.xlsx_filename, sheet_name=change_type.value, index=False)
            else:
                df.to_excel(self.xlsx_filename, sheet_name="report", index=False)

        if self.color:
            for credential in credentials:
                for line_data in credential.line_data_list:
                    # bright rule name and path or info
                    if isinstance(credential.ml_probability, float):
                        ml_probability_info = f" {credential.ml_probability:.6f}"
                    else:
                        ml_probability_info = ""
                    print(Style.BRIGHT + credential.rule_name +
                          f" {line_data.info or line_data.path}:{line_data.line_num}{ml_probability_info}" +
                          Style.RESET_ALL)
                    print(line_data.get_colored_line(hashed=self.hashed, subtext=self.subtext))

        if self.stdout:
            for credential in credentials:
                print(credential.to_str(hashed=self.hashed, subtext=self.subtext))

    @staticmethod
    def scan_time_limit(file_scan, provider: ContentProvider, time_limit: float) -> list[Candidate]:
        """Run file scan with a time limit."""
        start_time = time.perf_counter()
        _queue: queue.Queue[Exception | list[Candidate]] = queue.Queue()

        def time_limited_thread(_provider):
            try:
                _queue.put(file_scan(_provider))
            except Exception as _exc:  # pylint: disable=broad-exception-caught
                # all exceptions are passed to main process through queue
                _queue.put(_exc)

        thread = threading.Thread(target=time_limited_thread, args=(provider,), daemon=True)  # yapf: disable
        thread.start()
        thread.join(time_limit)
        if thread.is_alive() and (thread_id := thread.ident) and thread_id is not None:
            result = ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_long(thread_id),
                                                                ctypes.py_object(TimeoutError))
            if 0 == result:
                raise ValueError("Wrong thread id")
            if 1 < result:
                ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_long(thread_id), None)
                raise SystemError("PyThreadState_SetAsyncExc multiple threads executions")
            # second chance with the same time limit
            thread.join(time_limit)

        try:
            result = _queue.get_nowait()
            if isinstance(result, list):
                logger.info("Scan for '%s' completed in %.3f seconds", provider.descriptor,
                            time.perf_counter() - start_time)
                return result
            raise result
        except (queue.Empty, TimeoutError):
            logger.warning("Scan for '%s' timed out in %.3f seconds", provider.descriptor,
                           time.perf_counter() - start_time)
            return []
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # fallback
            logger.exception(exc)
            result = exc
        raise result
