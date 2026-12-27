"""Text on the screen: a word wider than the space must not hang the display."""
import threading

import pytest

shared = pytest.importorskip('shared')


class Font:
    """10 px a character."""
    def getlength(self, text):
        return 10 * len(text)


def wrap(text, width):
    out = []
    t = threading.Thread(target=lambda: out.append(
        shared.SharedData.wrap_text(None, text, Font(), width)), daemon=True)
    t.start()
    t.join(5)
    assert out, 'wrap_text did not finish'
    return out[0]


def test_ordinary_text_wraps_at_words():
    assert wrap('one two three', 80) == ['one two ', 'three ']
    assert wrap('', 80) == []


def test_a_word_that_is_too_wide_is_broken_not_retried_forever():
    lines = wrap('digging for vulnerabilities. now', 76)
    assert lines == ['digging ', 'for ', 'vulnera', 'bilitie', 's. now ']


@pytest.mark.parametrize('width', [5, 0, -20])
def test_no_room_at_all_still_ends(width):
    assert wrap('ab c', width) == ['a', 'b', 'c']
