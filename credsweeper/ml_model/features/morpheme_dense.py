from credsweeper.common import static_keyword_checklist
from credsweeper.credentials.candidate import Candidate
from credsweeper.ml_model.features.feature import Feature


class MorphemeDense(Feature):
    """Feature calculates morphemes density for a value"""

    # Exact substring variant: for every position/length, a morpheme is counted
    # only when it starts at or after the end of the previously counted
    # occurrence of the same morpheme. This matches the original per-morpheme
    # find() loop, where occurrences of one morpheme advance by its length
    # (non-overlapping) while different morphemes may overlap each other.
    _MORPHEMES: frozenset[str] = frozenset(static_keyword_checklist.morpheme_set)
    _LENGTHS: tuple[int, ...] = tuple(sorted({len(morpheme) for morpheme in _MORPHEMES}))

    def extract(self, candidate: Candidate) -> float:
        value = candidate.line_data_list[0].value
        if not value:
            return 0.0
        value = value.lower()
        morphemes_length = 0
        size = len(value)
        next_allowed: dict[str, int] = {}
        morphemes = MorphemeDense._MORPHEMES
        for pos in range(size):
            for length in MorphemeDense._LENGTHS:
                if size < pos + length:
                    break
                sub = value[pos:pos + length]
                if sub in morphemes and pos >= next_allowed.get(sub, 0):
                    morphemes_length += length
                    next_allowed[sub] = pos + length
        # normalization: minimal morpheme length is 3
        density = morphemes_length / size
        if 1.0 < density:
            # overlap morpheme case
            density = 1.0
        return density
