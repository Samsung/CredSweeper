import hashlib
import json
import logging
from pathlib import Path
from typing import Any, Callable

import numpy as np
from onnxruntime import InferenceSession, SessionOptions

from credsweeper.common.constants import ThresholdPreset, ML_HUNK
from credsweeper.credentials.candidate import Candidate
from credsweeper.credentials.candidate_key import CandidateKey
from credsweeper.logger import TRACE
from credsweeper.ml_model import features
from credsweeper.utils.util import Util

logger = logging.getLogger(__name__)


class MlValidator:
    """ML validation class"""
    MAX_LEN = 2 * ML_HUNK  # for whole line limit
    # used for initial fill
    ZERO_CHAR = '\x00'
    # applied for unknown characters
    FAKE_CHAR = '\x01'

    _dir_path = Path(__file__).parent
    _default_config = _dir_path / "ml_config.json"
    _default_model = _dir_path / "ml_model.onnx"

    def __init__(
            self,  #
            threshold: float | ThresholdPreset,  #
            ml_config: str | Path | None = None,  #
            ml_model: str | Path | None = None,  #
            ml_providers: str | None = None,  #
            ml_threads_limit: int | None = None,  #
    ) -> None:
        """Init

        Args:
            threshold: decision threshold
            ml_config: path to ml config
            ml_model: path to ml model
            ml_providers: coma separated list of providers https://onnxruntime.ai/docs/execution-providers/
            ml_threads_limit: throttling prevention limits
        """
        self.__ml_threads_limit = ml_threads_limit
        self.__session: InferenceSession | None = None

        if ml_config:
            ml_config_path = Path(ml_config)
        else:
            ml_config_path = MlValidator._default_config
        with open(ml_config_path, "rb") as f:
            __ml_config_data = f.read()

        model_config = json.loads(__ml_config_data)

        if ml_model:
            ml_model_path = Path(ml_model)
        else:
            ml_model_path = MlValidator._default_model
        with open(ml_model_path, "rb") as f:
            self.__ml_model_data = f.read()

        if ml_providers:
            self.ml_providers = ml_providers.split(',')
        else:
            self.ml_providers = ["CPUExecutionProvider"]

        if isinstance(threshold, float):
            self.threshold = threshold
        elif isinstance(threshold, ThresholdPreset) and "thresholds" in model_config:
            self.threshold = model_config["thresholds"][threshold.value]
        else:
            self.threshold = 0.5
            logger.warning("Use fallback threshold value: %s", self.threshold)

        char_set = set(model_config["char_set"])
        if len(char_set) != len(model_config["char_set"]):
            logger.warning('Duplicated symbols in "char_set"?')
        if self.ZERO_CHAR in char_set or self.FAKE_CHAR in char_set:
            raise ValueError(f'Unacceptable symbols 0x00 or 0x01 in "char_set"={char_set}')
        self.char_dict = {self.ZERO_CHAR: 0, self.FAKE_CHAR: 1}
        self.char_dict.update({
            char: index
            for index, char in enumerate(sorted(list(char_set)), start=len(self.char_dict))
        })
        self.num_classes = len(self.char_dict)
        # Byte lookup table for the ASCII fast path in _encode_into:
        # unknown bytes map to FAKE_CHAR, known chars to their index
        # (this includes ZERO_CHAR -> 0 and FAKE_CHAR -> 1).
        self._char_lut: np.ndarray = np.full(256, self.char_dict[self.FAKE_CHAR], dtype=np.intp)
        for _char, _index in self.char_dict.items():
            if ord(_char) < 256:
                self._char_lut[ord(_char)] = _index
        self._row_indices: dict[int, np.ndarray] = {}
        # Lazily probed feature layout (offsets/sizes/custom-call flags),
        # built from the first candidate seen; see _ensure_*_plan.
        self._common_offsets: list[int] | None = None
        self._common_sizes: list[int] = []
        self._common_custom: list[bool] = []
        self._common_dim: int = 0
        self._unique_offsets: list[int] | None = None
        self._unique_sizes: list[int] = []
        self._unique_custom: list[bool] = []
        self._unique_dim: int = 0

        self.common_feature_list = []
        self.unique_feature_list = []
        if logger.isEnabledFor(logging.INFO):
            config_md5 = hashlib.md5(__ml_config_data).hexdigest()
            model_md5 = hashlib.md5(self.__ml_model_data).hexdigest()
            logger.info("Init ML validator with providers: '%s' ; threads:%s ; model:'%s' md5:%s ; config:'%s' md5:%s",
                        self.ml_providers, self.__ml_threads_limit, ml_config_path, config_md5, ml_model_path,
                        model_md5)
            logger.log(TRACE, "%s", str(model_config))
        for feature_definition in model_config["features"]:
            feature_class = feature_definition["type"]
            kwargs = feature_definition.get("kwargs", {})
            feature_constructor = getattr(features, feature_class, None)
            if feature_constructor is None:
                raise ValueError(f"Error while parsing model details. Cannot create feature '{feature_class}'"
                                 f" from {feature_definition}")
            try:
                feature = feature_constructor(**kwargs)
            except TypeError:
                logger.error("Error while parsing model details. Cannot create feature '%s' from %s", feature_class,
                             feature_definition)
                raise
            if feature_definition["type"] in ["RuleName"]:
                self.unique_feature_list.append(feature)
            else:
                self.common_feature_list.append(feature)

    def __reduce__(self):
        # TypeError: cannot pickle 'onnxruntime.capi.onnxruntime_pybind11_state.InferenceSession' object
        self.__session = None
        return super().__reduce__()

    @property
    def session(self) -> InferenceSession:
        """session getter to prevent pickle error"""
        if not self.__session:
            if isinstance(self.__ml_threads_limit, int) and 0 < self.__ml_threads_limit:
                sess_options = SessionOptions()
                sess_options.intra_op_num_threads = self.__ml_threads_limit
                sess_options.inter_op_num_threads = self.__ml_threads_limit
                sess_options.use_per_session_threads = True
            else:
                # default options
                sess_options = None
            self.__session = InferenceSession(self.__ml_model_data,
                                              sess_options=sess_options,
                                              providers=self.ml_providers)
        if not self.__session:
            raise RuntimeError("InferenceSession was not initialized!")
        return self.__session

    def encode(self, text: str, limit: int) -> np.ndarray:
        """Encodes prepared text to array"""
        result_array: np.ndarray = np.zeros(shape=(limit, self.num_classes), dtype=np.float32)
        if not text:
            return result_array
        for i, c in enumerate(text):
            if i >= limit:
                break
            if c in self.char_dict:
                result_array[i, self.char_dict[c]] = 1.0
            else:
                result_array[i, self.char_dict[MlValidator.FAKE_CHAR]] = 1.0
        return result_array

    def encode_line(self, text: str, position: int):
        """Encodes line with balancing for position"""
        offset = len(text) - len(text.lstrip())
        pos = position - offset
        stripped = text.strip()
        if MlValidator.MAX_LEN < len(stripped):
            stripped = Util.subtext(stripped, pos, ML_HUNK)
        return self.encode(stripped, MlValidator.MAX_LEN)

    def encode_value(self, text: str) -> np.ndarray:
        """Encodes line with balancing for position"""
        stripped = text.strip()
        return self.encode(stripped[:ML_HUNK], ML_HUNK)

    def _encode_into(self, out: np.ndarray, text: str, limit: int) -> None:
        """Encode text into a preallocated (limit, num_classes) zeroed buffer.

        Exactly matches encode(): characters beyond limit are dropped,
        known characters map to their index, others to FAKE_CHAR.
        The caller owns zeroing `out` (chunk buffers are zeroed once on
        allocation and after each batch run).
        """
        if not text or limit <= 0:
            return
        truncated = text[:limit]
        if truncated.isascii():
            rows = self._row_indices.get(limit)
            if rows is None:
                rows = np.arange(limit)
                self._row_indices[limit] = rows
            indices = self._char_lut[np.frombuffer(truncated.encode("ascii"), dtype=np.uint8)]
            out[rows[:len(truncated)], indices] = 1.0
            return
        fake_index = self.char_dict[MlValidator.FAKE_CHAR]
        char_dict = self.char_dict
        for i, char in enumerate(truncated):
            out[i, char_dict.get(char, fake_index)] = 1.0

    def _encode_line_into(self, out: np.ndarray, text: str, position: int) -> None:
        """_encode_into variant of encode_line() written into `out`."""
        offset = len(text) - len(text.lstrip())
        pos = position - offset
        stripped = text.strip()
        if MlValidator.MAX_LEN < len(stripped):
            stripped = Util.subtext(stripped, pos, ML_HUNK)
        self._encode_into(out, stripped, MlValidator.MAX_LEN)

    def _call_model(self, line_input: np.ndarray, variable_input: np.ndarray, value_input: np.ndarray,
                    feature_input: np.ndarray) -> np.ndarray:
        input_feed: dict[str, np.ndarray] = {
            "line_input": line_input.astype(np.float32),
            "variable_input": variable_input.astype(np.float32),
            "value_input": value_input.astype(np.float32),
            "feature_input": feature_input.astype(np.float32),
        }
        result = self.session.run(output_names=None, input_feed=input_feed)
        if result and isinstance(result[0], np.ndarray):
            return result[0]
        raise RuntimeError(f"Unexpected type {type(result[0])}")

    @staticmethod
    def _probe_feature(feature: Any, candidate: Candidate) -> tuple[np.ndarray, bool]:
        """Call a feature once, returning (flattened values, is_custom_call).

        Features with a custom ``__call__`` (WordInPath, FileExtension,
        RuleName) raise NotImplementedError from extract() by design; for
        them the single-candidate ``feature([candidate])`` form is used,
        exactly as the previous ``feature([candidate])[0]`` plumbing did.
        """
        try:
            values = feature.extract(candidate)
            is_custom = False
        except NotImplementedError:
            values = feature([candidate])
            is_custom = True
        return np.asarray(values).ravel(), is_custom

    def _ensure_common_plan(self, candidate: Candidate) -> None:
        """Probe common feature sizes once and cache offsets/sizes/flags."""
        if self._common_offsets is not None and len(self._common_offsets) == len(self.common_feature_list):
            return
        offsets: list[int] = []
        sizes: list[int] = []
        custom: list[bool] = []
        offset = 0
        for feature in self.common_feature_list:
            values, is_custom = self._probe_feature(feature, candidate)
            offsets.append(offset)
            sizes.append(int(values.size))
            custom.append(is_custom)
            offset += int(values.size)
        self._common_offsets = offsets
        self._common_sizes = sizes
        self._common_custom = custom
        self._common_dim = offset

    def _ensure_unique_plan(self, candidate: Candidate) -> None:
        """Probe unique feature sizes once and cache offsets/sizes/flags."""
        if self._unique_offsets is not None and len(self._unique_offsets) == len(self.unique_feature_list):
            return
        offsets: list[int] = []
        sizes: list[int] = []
        custom: list[bool] = []
        offset = 0
        for feature in self.unique_feature_list:
            values, is_custom = self._probe_feature(feature, candidate)
            offsets.append(offset)
            sizes.append(int(values.size))
            custom.append(is_custom)
            offset += int(values.size)
        self._unique_offsets = offsets
        self._unique_sizes = sizes
        self._unique_custom = custom
        self._unique_dim = offset

    def _fill_common_features(self, out: np.ndarray, candidate: Candidate) -> None:
        """Write this candidate's common features into out[0:_common_dim]."""
        self._ensure_common_plan(candidate)
        assert self._common_offsets is not None
        for feature, offset, size, is_custom in zip(self.common_feature_list, self._common_offsets,
                                                    self._common_sizes, self._common_custom):
            if is_custom:
                values = np.asarray(feature([candidate])).ravel()
            else:
                values = np.asarray(feature.extract(candidate)).ravel()
            out[offset:offset + size] = values

    def _fill_unique_features(self, out: np.ndarray, candidates: list[Candidate]) -> None:
        """Write the OR of unique features over candidates into out[0:_unique_dim]."""
        self._ensure_unique_plan(candidates[0])
        assert self._unique_offsets is not None
        if self._unique_dim:
            out[:self._unique_dim] = 0
        for feature, offset, size, is_custom in zip(self.unique_feature_list, self._unique_offsets,
                                                    self._unique_sizes, self._unique_custom):
            segment = out[offset:offset + size]
            if is_custom and type(feature).__name__ == "RuleName":
                # RuleName.__call__ already unions rule names over all
                # candidates (word_in_ over a set) - one call is the OR.
                segment[:] = np.asarray(feature(candidates)).ravel()
                continue
            for candidate in candidates:
                if is_custom:
                    values = np.asarray(feature([candidate])).ravel()
                else:
                    values = np.asarray(feature.extract(candidate)).ravel()
                np.maximum(segment, values, out=segment)

    def extract_common_features(self, candidates: list[Candidate]) -> np.ndarray:
        """Extract features that are guaranteed to be the same for all candidates on the same line with same value."""
        default_candidate = candidates[0]
        self._ensure_common_plan(default_candidate)
        feature_array: np.ndarray = np.empty(self._common_dim, dtype=np.float64)
        self._fill_common_features(feature_array, default_candidate)
        return feature_array

    def extract_unique_features(self, candidates: list[Candidate]) -> np.ndarray:
        """Extract features that can be different between candidates. Join them with or operator."""
        default_candidate = candidates[0]
        self._ensure_unique_plan(default_candidate)
        feature_array: np.ndarray = np.zeros(self._unique_dim, dtype=np.int8)
        self._fill_unique_features(feature_array, candidates)
        return feature_array

    def get_group_features(self, candidates: list[Candidate]) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """
        `np.newaxis` used to add new dimension if front, so input will be treated as a batch
        """
        # all candidates are from the same line
        default_candidate = candidates[0]
        line_input = self.encode_line(default_candidate.line_data_list[0].line,
                                      default_candidate.line_data_list[0].value_start)[np.newaxis]
        variable = ''
        value = ''
        for candidate in candidates:
            if not variable and candidate.line_data_list[0].variable:
                variable = candidate.line_data_list[0].variable
            if not value and candidate.line_data_list[0].value:
                value = candidate.line_data_list[0].value
            if variable and value:
                break
        variable_input = self.encode_value(variable)[np.newaxis]
        value_input = self.encode_value(value)[np.newaxis]
        feature_array = self.extract_features(candidates)
        return line_input, variable_input, value_input, feature_array

    def extract_features(self, candidates: list[Candidate]) -> np.ndarray:
        """extracts common and unique features from list of candidates"""
        default_candidate = candidates[0]
        self._ensure_common_plan(default_candidate)
        self._ensure_unique_plan(default_candidate)
        feature_array: np.ndarray = np.empty(self._common_dim + self._unique_dim, dtype=np.float64)
        self._fill_common_features(feature_array, default_candidate)
        self._fill_unique_features(feature_array[self._common_dim:], candidates)
        return feature_array[np.newaxis]

    def _batch_call_model(self, line_input_list, variable_input_list, value_input_list, features_list) -> np.ndarray:
        """auxiliary method to invoke twice"""
        line_inputs_vstack = np.vstack(line_input_list)
        variable_inputs_vstack = np.vstack(variable_input_list)
        value_inputs_vstack = np.vstack(value_input_list)
        feature_array_vstack = np.vstack(features_list)
        result_call = self._call_model(line_inputs_vstack, variable_inputs_vstack, value_inputs_vstack,
                                       feature_array_vstack)
        result = result_call[:, 0]
        return result

    def validate_groups(
        self,
        group_list: list[tuple[CandidateKey, list[Candidate]]],
        batch_size: int,
        progress_callback: Callable[[str, int, int], None] | None,
    ) -> tuple[np.ndarray, np.ndarray]:
        """Use ml model on list of candidate groups.

        Args:
            group_list: List of tuples (value, group)
            batch_size: ML model batch
            progress_callback: callback for progress bar

        Return:
            Boolean numpy array with decision based on the threshold,
            and numpy array with probability predicted by the model

        """
        len_group_list = len(group_list)
        if progress_callback:
            progress_callback(" ml", 0, len_group_list)
        probability: np.ndarray = np.zeros(len_group_list, dtype=np.float32)
        if 0 < len_group_list:
            # Streaming chunks: preallocate buffers for one chunk only
            # (never all groups), fill chunk by chunk, and run the model
            # on buffer slices. Chunk size honors the configured
            # batch_size; allocation is min(batch_size, group count) so a
            # huge configured batch with few groups does not over-allocate.
            chunk_size = batch_size if batch_size and 0 < batch_size else 16
            alloc = min(chunk_size, len_group_list)
            line_buf: np.ndarray = np.zeros((alloc, MlValidator.MAX_LEN, self.num_classes), dtype=np.float32)
            variable_buf: np.ndarray = np.zeros((alloc, ML_HUNK, self.num_classes), dtype=np.float32)
            value_buf: np.ndarray = np.zeros((alloc, ML_HUNK, self.num_classes), dtype=np.float32)
            feature_buf: np.ndarray | None = None
            head = 0
            in_chunk = 0
            session = self.session
            for n, (_group_key, candidates) in enumerate(group_list, start=1):
                default_candidate = candidates[0]
                default_line_data = default_candidate.line_data_list[0]
                if feature_buf is None:
                    self._ensure_common_plan(default_candidate)
                    self._ensure_unique_plan(default_candidate)
                    feature_dim = self._common_dim + self._unique_dim
                    feature_buf = np.zeros((alloc, feature_dim), dtype=np.float32)
                self._encode_line_into(line_buf[in_chunk], default_line_data.line, default_line_data.value_start)
                variable = ''
                value = ''
                for candidate in candidates:
                    if not variable and candidate.line_data_list[0].variable:
                        variable = candidate.line_data_list[0].variable
                    if not value and candidate.line_data_list[0].value:
                        value = candidate.line_data_list[0].value
                    if variable and value:
                        break
                self._encode_into(variable_buf[in_chunk], variable.strip()[:ML_HUNK], ML_HUNK)
                self._encode_into(value_buf[in_chunk], value.strip()[:ML_HUNK], ML_HUNK)
                feature_row = feature_buf[in_chunk]
                self._fill_common_features(feature_row, default_candidate)
                self._fill_unique_features(feature_row[self._common_dim:], candidates)
                in_chunk += 1
                if chunk_size == in_chunk:
                    result = session.run(output_names=None, input_feed={
                        "line_input": line_buf[:in_chunk],
                        "variable_input": variable_buf[:in_chunk],
                        "value_input": value_buf[:in_chunk],
                        "feature_input": feature_buf[:in_chunk],
                    })
                    probability[head:head + in_chunk] = result[0][:, 0]
                    head += in_chunk
                    in_chunk = 0
                    # Buffers are reused for the next chunk: re-zero them.
                    line_buf[:] = 0
                    variable_buf[:] = 0
                    value_buf[:] = 0
                if progress_callback:
                    progress_callback(" ml", n, len_group_list)
            if in_chunk:
                assert feature_buf is not None
                result = session.run(output_names=None, input_feed={
                    "line_input": line_buf[:in_chunk],
                    "variable_input": variable_buf[:in_chunk],
                    "value_input": value_buf[:in_chunk],
                    "feature_input": feature_buf[:in_chunk],
                })
                probability[head:head + in_chunk] = result[0][:, 0]
        is_cred = self.threshold <= probability
        if logger.isEnabledFor(TRACE):
            for i, decision in enumerate(is_cred):
                logger.log(TRACE, "ML decision: %s with prediction: %s for value: %s", decision, probability[i],
                           group_list[i][0])
        # apply cast to float to avoid json export issue
        return is_cred, probability.astype(float)
