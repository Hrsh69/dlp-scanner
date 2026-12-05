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
