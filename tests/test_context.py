from dlp_scanner.detectors.context import boosted_score, find_keywords

KW = ("card", "cc", "payment")


def test_finds_keyword_before_and_after():
    text = "card: 4111 ok"
    assert find_keywords(text, 6, 10, KW) == ("card",)
    text = "4111 is my payment"
    assert find_keywords(text, 0, 4, KW) == ("payment",)


def test_case_insensitive():
    assert find_keywords("CARD 4111", 5, 9, KW) == ("card",)


def test_whole_words_only():
    # "cc" must not match inside "account"
    assert find_keywords("account 4111", 8, 12, KW) == ()
    assert find_keywords("cardholder 4111", 11, 15, KW) == ()


def test_underscore_prefix_still_matches():
    assert find_keywords("api_key=4111", 8, 12, ("key",)) == ("key",)


def test_match_itself_is_excluded():
    text = "card@example.com"
    assert find_keywords(text, 0, len(text), ("card",)) == ()


def test_window_limits_search():
    text = "card" + " " * 100 + "4111"
    assert find_keywords(text, 104, 108, KW, window=60) == ()
    assert find_keywords(text, 104, 108, KW, window=200) == ("card",)


def test_no_keywords():
    assert find_keywords("anything", 0, 3, ()) == ()


def test_boosted_score():
    assert boosted_score(0.6, ("card",)) == 0.8
    assert boosted_score(0.6, ()) == 0.6
    assert boosted_score(0.95, ("card",)) == 1.0


def test_keywords_on_other_lines_do_not_count():
    text = "password rotated yesterday\nvalue 4111\nthanks, card closed"
    start = text.index("4111")
    assert find_keywords(text, start, start + 4, ("password", "card")) == ()


def test_keyword_on_the_same_line_still_counts_in_multiline_text():
    text = "unrelated\ncard 4111 here\nunrelated"
    start = text.index("4111")
    assert find_keywords(text, start, start + 4, ("card",)) == ("card",)


def test_match_on_first_and_last_line():
    assert find_keywords("card 4111", 5, 9, ("card",)) == ("card",)
    assert find_keywords("x\n4111 card", 2, 6, ("card",)) == ("card",)
