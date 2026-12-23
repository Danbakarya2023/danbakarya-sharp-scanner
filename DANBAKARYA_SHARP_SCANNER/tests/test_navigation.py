from main import filter_navigation_pages


def test_filter_navigation_pages_matches_case_insensitively() -> None:
    pages = ["Quick Scan", "Disk Cleanup", "Settings"]

    assert filter_navigation_pages(pages, " scan ") == ["Quick Scan"]


def test_filter_navigation_pages_returns_every_page_for_empty_query() -> None:
    pages = ["Quick Scan", "Settings"]

    assert filter_navigation_pages(pages, "") == pages


def test_filter_navigation_pages_returns_empty_for_no_match() -> None:
    assert filter_navigation_pages(["Quick Scan", "Settings"], "printer") == []
