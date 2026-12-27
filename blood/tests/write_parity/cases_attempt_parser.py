"""Differential cases for learner page parser and media boundaries (ATT-13/14)."""
from __future__ import annotations

import copy
from typing import Any

from auth_parity.harness import Reply
from read_parity.support import ORIGIN, expect_exit, run_quiz_show
from write_parity.cases_assessment_create import _quiz_create_argv
from write_parity.cases_attempt import (
    ASSERT_INTENTIONAL_DIVERGENCE,
    ASSERT_PARITY,
    CHECKPOINT_INVALID_MESSAGE,
    TAB_ID,
    WHOAMI_PATH,
    _assert_start_error,
    _assertion_label,
    _decrypt_cursor,
    _page_route,
)
from write_parity.cases_attempt_page import (
    NOT_CURRENT_MESSAGE,
    POSTED_SCOPES,
    REFERENCE_INVALID,
    _blank,
    _checkboxes,
    _install_page_routes,
    _learner_question,
    _page_args,
    _page_body,
    _radios,
    _rewrite_cursor,
    _segment,
    _start_cursor,
)
from write_parity.support import (
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    seed_cookies,
    text_reply,
)

CASES, case = case_registry()


def _assert_questions(
    tc: Any,
    body: bytes,
    expected: list[dict[str, Any]],
    tag: str,
) -> dict[str, Any]:
    _install_page_routes(tc, body)
    result = tc.run(_page_args(json_output=True))
    tagged = _assertion_label(tc, tag, ASSERT_PARITY)
    data = parse_success(tc, result, tagged)
    if data.get("questions") != expected or data.get("timer") is not None:
        raise AssertionError(f"{tagged}: questions mismatch: {data!r} != {expected!r}")
    return result


@case(
    "ATT-13-attempt-parser-controls-and-text",
    "attempt page parses visible controls, opaque ids, blanks, authored text, scripts and inline scripts",
    "ATT-13",
)
def att_13_attempt_parser_controls_and_text(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before = path.read_bytes()
    q1 = _learner_question(
        1,
        _radios(1, ["o4330", "o89", "o7"], checked=("o89",)),
        prompt="Practice good password management",
        saved="True",
    )
    q2 = _learner_question(
        2, _radios(2, ["501", "502"]), prompt="Two&nbsp;plus two\nis?", saved="False"
    )
    q3 = _learner_question(
        3,
        _checkboxes(3, ["o11", "o12", "o13"], checked=("o11", "o13")),
        prompt="Use a secret token generator",
        saved="True",
    )
    q4 = _learner_question(
        4,
        _segment("Two plus two is")
        + _blank(4, "601", "four")
        + _segment("and three plus three is")
        + _blank(4, "602")
        + _segment("in total."),
        prompt="",
        saved="False",
    )
    q5 = _learner_question(
        5,
        _radios(5, ["o1", "o2"]),
        prompt='<p>What does {"a": 1}["a"] return?</p>',
        saved="False",
    )
    q6 = _learner_question(
        6,
        _radios(6, ["o1", "o2"]),
        prompt=(
            "<p>un<b>believ</b>able</p><p>next<br>line</p> "
            "Is H<sub>2</sub>O x<sup>y<sup>2</sup></sup>? Evaluate x<sup>2<br>3</sup>"
        ),
        saved="False",
    )
    q7 = _learner_question(
        7,
        _radios(7, ["o1", "o2"]),
        prompt="<p>Pick the\u00ad right\ufeff answer\u200b.</p>",
        saved="False",
    )
    q8 = _learner_question(
        8,
        _radios(8, ["o1", "o2"]),
        prompt="<p>Pick \u202eone</p>",
        saved="False",
    )
    q9 = _learner_question(
        9,
        _radios(9, ["o1", "o2"]),
        prompt="<p>bad\x1bthing</p>",
        saved="False",
    )
    q10 = _learner_question(
        10,
        _radios(10, ["o1", "o2"])
        + '<template><input type="radio" name="tAtom210_300" value="o9"></template>',
        prompt=(
            '<p>Pick one.<script>var t="SESSION_SENTINEL"</script>'
            '<input type="hidden" name="z_x" value="SESSION_SENTINEL">'
            "<template><p>SECRET_ANSWER</p></template></p>"
        ),
        saved="False",
    )

    def _choice(qid: str, text: str) -> dict[str, str]:
        return {"choice_id": qid, "text": text}

    def _question(
        qid: int,
        number: int,
        text: str,
        kind: str,
        supported: bool,
        choices: list[dict[str, str]],
        selected: list[str],
        saved: bool,
        blanks: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return {
            "question_id": qid,
            "number": number,
            "text": text,
            "kind": kind,
            "supported": supported,
            "choices": choices,
            "selected_choice_ids": selected,
            "blanks": blanks or [],
            "images": [],
            "saved": saved,
        }

    expected = [
        _question(
            101, 1, "Practice good password management", "single-choice", True,
            [_choice("o4330", "Option o4330"), _choice("o89", "Option o89"), _choice("o7", "Option o7")],
            ["o89"], True,
        ),
        _question(
            102, 2, "Two plus two is?", "single-choice", True,
            [_choice("501", "Option 501"), _choice("502", "Option 502")], [], False,
        ),
        _question(
            103, 3, "Use a secret token generator", "multi-select", True,
            [_choice("o11", "Option o11"), _choice("o12", "Option o12"), _choice("o13", "Option o13")],
            ["o11", "o13"], True,
        ),
        _question(
            104, 4, "Two plus two is (blank 1) and three plus three is (blank 2) in total.",
            "fill-blank", True, [], [], False,
            [
                {"blank_id": "601", "number": 1, "value": "four"},
                {"blank_id": "602", "number": 2, "value": ""},
            ],
        ),
        _question(
            105, 5, 'What does {"a": 1}["a"] return?', "single-choice", True,
            [_choice("o1", "Option o1"), _choice("o2", "Option o2")], [], False,
        ),
        _question(
            106, 6,
            "unbelievable next line Is H_{2}O x^{y^{2}}? Evaluate x^{2 3}",
            "single-choice", True,
            [_choice("o1", "Option o1"), _choice("o2", "Option o2")], [], False,
        ),
        _question(
            107, 7, "Pick the right answer.", "single-choice", True,
            [_choice("o1", "Option o1"), _choice("o2", "Option o2")], [], False,
        ),
        _question(
            108, 8, "", "unsupported", False,
            [_choice("o1", "Option o1"), _choice("o2", "Option o2")], [], False,
        ),
        _question(
            109, 9, "", "unsupported", False,
            [_choice("o1", "Option o1"), _choice("o2", "Option o2")], [], False,
        ),
        _question(
            110, 10, "Pick one.", "single-choice", True,
            [_choice("o1", "Option o1"), _choice("o2", "Option o2")], [], False,
        ),
    ]
    body = _page_body("".join([q1, q2, q3, q4, q5, q6, q7, q8, q9, q10]))
    result = _assert_questions(tc, body, expected, "parser-controls")
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        "parser-controls",
        cookies=cookies,
    )
    if path.read_bytes() != before:
        raise AssertionError("parser-controls: page read rewrote the cursor")
    return {"questions": len(expected), "requests": 2}


@case(
    "ATT-13-attempt-parser-rejects-malformed-pages",
    "attempt page rejects malformed ids, names, duplicates, identity, missing prompts and oversized responses",
    "ATT-13",
)
def att_13_attempt_parser_rejects_malformed_pages(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before_raw = path.read_bytes()
    before_state = _decrypt_cursor(tc, path)
    base_radios = _radios(1, ["o1", "o2"])
    blank_fb = _segment("Two is") + _blank(1, "601")
    variants: list[tuple[str, bytes, str, str]] = []

    def _body(content: str, **kwargs: Any) -> bytes:
        return _page_body(content, **kwargs)

    variants.extend([
        ("radio-invalid-token", _body(_learner_question(1, _radios(1, ["o1", "x2"]))), "validation", NOT_CURRENT_MESSAGE),
        ("radio-long-token", _body(_learner_question(1, _radios(1, ["o1", "o" + "1" * 19]))), "validation", NOT_CURRENT_MESSAGE),
        ("radio-unicode-token", _body(_learner_question(1, _radios(1, ["o1", "o\u0663"]))), "validation", NOT_CURRENT_MESSAGE),
        ("radio-negative-token", _body(_learner_question(1, _radios(1, ["o1", "-2"]))), "validation", NOT_CURRENT_MESSAGE),
        ("radio-zero-token", _body(_learner_question(1, _radios(1, ["o1", "0"]))), "validation", NOT_CURRENT_MESSAGE),
        ("radio-decimal-token", _body(_learner_question(1, _radios(1, ["o1", "1.5"]))), "validation", NOT_CURRENT_MESSAGE),
        ("radio-duplicate-choice", _body(_learner_question(1, _radios(1, ["o1", "o1"]))), "validation", NOT_CURRENT_MESSAGE),
        ("radio-two-checked", _body(_learner_question(1, _radios(1, ["o1", "o2"], checked=("o1", "o2")))), "validation", NOT_CURRENT_MESSAGE),
        ("checkbox-value-on", _body(_learner_question(1, _checkboxes(1, ["o1", "o2"]).replace('value="1"', 'value="on"', 1))), "validation", NOT_CURRENT_MESSAGE),
        ("checkbox-extra-suffix", _body(_learner_question(1, _checkboxes(1, ["o1", "o2"]).replace('name="tAtom201_300_o1"', 'name="tAtom201_300_o1_x"'))), "validation", NOT_CURRENT_MESSAGE),
        ("checkbox-empty-suffix", _body(_learner_question(1, _checkboxes(1, ["o1", "o2"]).replace('name="tAtom201_300_o1"', 'name="tAtom201_300_"'))), "validation", NOT_CURRENT_MESSAGE),
        ("blank-space-id", _body(_learner_question(1, _segment("Two is") + _blank(1, "60 1"), prompt="")), "validation", NOT_CURRENT_MESSAGE),
        ("blank-duplicate-id", _body(_learner_question(1, _segment("Two is") + _blank(1, "601") + _blank(1, "601"), prompt="")), "validation", NOT_CURRENT_MESSAGE),
        ("duplicate-label-id", _body(_learner_question(1, _checkboxes(1, ["o1", "o2"]).replace("tAtom201_300_o2_id", "tAtom201_300_o1_id"))), "validation", NOT_CURRENT_MESSAGE),
        ("duplicate-group", _body(_learner_question(1, _radios(1, ["o1", "o2"])) + _learner_question(2, _radios(2, ["o3", "o4"]), tid=201)), "validation", NOT_CURRENT_MESSAGE),
        ("duplicate-question-id", _body(_learner_question(1, _radios(1, ["o1", "o2"])) + _learner_question(2, _radios(2, ["o3", "o4"]), qid=101)), "validation", NOT_CURRENT_MESSAGE),
        ("duplicate-ordinal", _body(_learner_question(1, _radios(1, ["o1", "o2"])) + _learner_question(1, _radios(2, ["o3", "o4"]), qid=102, tid=202)), "validation", NOT_CURRENT_MESSAGE),
        ("wrong-metadata-page", _body(_learner_question(1, _radios(1, ["o1", "o2"]), page=2)), "validation", NOT_CURRENT_MESSAGE),
        ("isprv-nonempty", _body(_learner_question(1, base_radios), isprv="1"), "validation", NOT_CURRENT_MESSAGE),
        ("second-form", _body(_learner_question(1, base_radios)) + b"<form></form>", "validation", NOT_CURRENT_MESSAGE),
        ("no-form", b"<html>Login</html>", "validation", NOT_CURRENT_MESSAGE),
        ("duplicate-hidden", _body(_learner_question(1, base_radios)).replace(b"</form>", b'<input type="hidden" name="ou" value="10"></form>', 1), "validation", NOT_CURRENT_MESSAGE),
        ("missing-prompt", _body(_learner_question(1, base_radios, prompt="")), "validation", NOT_CURRENT_MESSAGE),
        ("attempt-mismatch", _body(_learner_question(1, base_radios), attempt_id=31), "validation", NOT_CURRENT_MESSAGE),
    ])
    oversized = _page_body(_learner_question(1, base_radios))
    oversized = oversized + b"<!--" + b"x" * 2097152 + b"-->"
    variants.append(
        (
            "oversized-response",
            oversized,
            "network",
            "Binary download exceeds the configured size limit.",
        )
    )
    checked: list[str] = []
    for name, body, native_code, message in variants:
        _install_page_routes(tc, body)
        result = tc.run(_page_args(json_output=True))
        tag = _assertion_label(tc, f"parser-reject-{name}", ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            f"parser-reject-{name}",
            classification=ASSERT_PARITY,
            native_code=native_code,
            native_message=message,
            reference_message=message,
        )
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        if path.read_bytes() != before_raw or _decrypt_cursor(tc, path) != before_state:
            raise AssertionError(f"{tag}: rejected page changed the cursor")
        checked.append(name)
    return {"rejections": checked, "requests_each": 2}


@case(
    "ATT-13-attempt-parser-unsupported-questions",
    "attempt page marks mixed, disabled, malformed-name, text-control and blank edge questions unsupported without aborting",
    "ATT-13",
)
def att_13_attempt_parser_unsupported_questions(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before = path.read_bytes()

    def _q(
        qid: int,
        number: int,
        text: str,
        kind: str,
        supported: bool,
        choices: list[dict[str, str]] | None = None,
        selected: list[str] | None = None,
        blanks: list[dict[str, Any]] | None = None,
        saved: bool = False,
    ) -> dict[str, Any]:
        return {
            "question_id": qid,
            "number": number,
            "text": text,
            "kind": kind,
            "supported": supported,
            "choices": choices or [],
            "selected_choice_ids": selected or [],
            "blanks": blanks or [],
            "images": [],
            "saved": saved,
        }

    def _choice(cid: str, text: str) -> dict[str, str]:
        return {"choice_id": cid, "text": text}

    valid_q2 = _q(
        102, 2, "Pick the right answer.", "single-choice", True,
        [_choice("o4", "Option o4"), _choice("o5", "Option o5")],
    )
    variants: list[tuple[str, bytes, list[dict[str, Any]]]] = [
        (
            "mixed-controls",
            _page_body(_learner_question(1, _radios(1, ["o1", "o2"]) + _checkboxes(1, ["o3"]), prompt="Mixed.")),
            [_q(101, 1, "Mixed.", "unsupported", False)],
        ),
        (
            "textarea",
            _page_body(_learner_question(1, '<textarea name="tAtom201_300_7"></textarea>', prompt="Text area.")),
            [_q(101, 1, "Text area.", "unsupported", False)],
        ),
        (
            "select",
            _page_body(_learner_question(1, '<select name="tAtom201_300_7"><option>1</option></select>', prompt="Select.")),
            [_q(101, 1, "Select.", "unsupported", False)],
        ),
        (
            "number-input",
            _page_body(_learner_question(1, '<input type="number" name="tAtom201_300_7">', prompt="Number.")),
            [_q(101, 1, "Number.", "unsupported", False)],
        ),
        (
            "disabled-radio",
            _page_body(_learner_question(1, _radios(1, ["o1", "o2"]).replace("<input", "<input disabled", 1))),
            [
                _q(
                    101, 1, "Pick the right answer.", "unsupported", False,
                    [_choice("o1", "Option o1"), _choice("o2", "Option o2")],
                )
            ],
        ),
        (
            "readonly-blank",
            _page_body(_learner_question(1, _segment("Two is") + _blank(1, "601").replace("<input", "<input readonly"), prompt="")),
            [_q(101, 1, "Two is (blank 1)", "unsupported", False, blanks=[{"blank_id": "601", "number": 1, "value": ""}])],
        ),
        (
            "blank-content-input",
            _page_body(_learner_question(1, _segment("Two is") + _blank(1, "601") + _segment('<input type="text"> or') + _blank(1, "602"), prompt="")),
            [
                _q(
                    101, 1, "Two is (blank 1) or (blank 2)", "unsupported", False,
                    blanks=[
                        {"blank_id": "601", "number": 1, "value": ""},
                        {"blank_id": "602", "number": 2, "value": ""},
                    ],
                )
            ],
        ),
        (
            "blank-in-legend",
            _page_body(
                _learner_question(1, _segment("Fill the blank."), prompt="").replace(
                    "<fieldset><legend>Question 1 options:",
                    "<fieldset disabled><legend>2+2= " + _blank(1, "601"),
                    1,
                )
            ),
            [_q(101, 1, "Fill the blank.", "unsupported", False, blanks=[{"blank_id": "601", "number": 1, "value": ""}])],
        ),
        (
            "oversized-blank",
            _page_body(_learner_question(1, _segment("Two is") + _blank(1, "601", "x" * 10001), prompt="")),
            [_q(101, 1, "Two is (blank 1)", "unsupported", False, blanks=[{"blank_id": "601", "number": 1, "value": ""}])],
        ),
        (
            "other-group",
            _page_body(
                _learner_question(1, _radios(1, ["o1", "o2"]).replace('name="tAtom201_300"', 'name="tAtom999_300"', 1))
                + _learner_question(2, _radios(2, ["o4", "o5"]))
            ),
            [_q(101, 1, "Pick the right answer.", "unsupported", False), valid_q2],
        ),
        (
            "textbox-not-blank",
            _page_body(
                _learner_question(1, '<input type="text" name="tAtom201_300" value="12">')
                + _learner_question(2, _radios(2, ["o4", "o5"]))
            ),
            [_q(101, 1, "Pick the right answer.", "unsupported", False), valid_q2],
        ),
        (
            "no-prompt-mixed",
            _page_body(
                _learner_question(1, _radios(1, ["o1", "o2"]) + _checkboxes(1, ["o3"]), prompt="")
                + _learner_question(2, _radios(2, ["o4", "o5"]))
            ),
            [_q(101, 1, "", "unsupported", False), valid_q2],
        ),
        (
            "radio-name-other-group",
            _page_body(
                _learner_question(1, _radios(1, ["o1", "o2"]), saved="True")
                + _learner_question(2, _radios(2, ["o3", "o4"]).replace('name="tAtom202_300"', 'name="tAtom201_300"'))
            ),
            [
                _q(
                    101, 1, "Pick the right answer.", "single-choice", True,
                    [_choice("o1", "Option o1"), _choice("o2", "Option o2")],
                    saved=True,
                ),
                _q(102, 2, "Pick the right answer.", "unsupported", False),
            ],
        ),
        (
            "uppercase-radio-and-missing-type-blank",
            _page_body(
                _learner_question(1, _radios(1, ["o1", "o2"]).replace('type="radio"', 'type="RADIO"'))
                + _learner_question(2, _segment("Two is") + _blank(2, "601").replace('type="text" ', ""), prompt="")
            ),
            [
                _q(
                    101, 1, "Pick the right answer.", "single-choice", True,
                    [_choice("o1", "Option o1"), _choice("o2", "Option o2")],
                ),
                _q(
                    102, 2, "Two is (blank 1)", "fill-blank", True,
                    blanks=[{"blank_id": "601", "number": 1, "value": ""}],
                ),
            ],
        ),
        (
            "bogus-type-is-text",
            _page_body(
                _learner_question(
                    1,
                    _segment("Two is") + _blank(1, "601").replace('type="text"', 'type="bogus"'),
                    prompt="",
                )
            ),
            [
                _q(
                    101, 1, "Two is (blank 1)", "fill-blank", True,
                    blanks=[{"blank_id": "601", "number": 1, "value": ""}],
                )
            ],
        ),
        (
            "choice-image-invalid",
            _page_body(
                _learner_question(1, _checkboxes(1, ["o1", "o2"]).replace("Option o1", '<img alt="diagram">'))
            ),
            [
                {
                    **_q(
                        101, 1, "Pick the right answer.", "unsupported", False,
                        [_choice("o1", "[image 1: diagram]"), _choice("o2", "Option o2")],
                    ),
                    "images": [{"number": 1, "src": None, "alt": "diagram"}],
                }
            ],
        ),
    ]
    checked: list[str] = []
    for name, body, expected in variants:
        result = _assert_questions(tc, body, expected, f"parser-unsupported-{name}")
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            f"parser-unsupported-{name}",
            cookies=cookies,
        )
        if path.read_bytes() != before:
            raise AssertionError(f"parser-unsupported-{name}: page read rewrote cursor")
        checked.append(name)
    return {"variants": checked, "requests_each": 2}


@case(
    "ATT-13-attempt-parser-visible-page-controls",
    "attempt page detects rendered Next and Previous controls under CSS, inert and fieldset rules",
    "ATT-13",
)
def att_13_attempt_parser_visible_page_controls(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before = path.read_bytes()
    next_variants = [
        ("visible", '<button type="button">Next Page</button>', True),
        ("d2l-hidden-ancestor", '<div class="d2l-hidden"><button type="button">Next Page</button></div>', False),
        ("hidden-button", '<button type="button" hidden>Next Page</button>', False),
        ("style-display-none-ancestor", '<div style="color: red; DISPLAY: none"><button type="button">Next Page</button></div>', False),
        ("style-visibility-hidden", '<button type="button" style="visibility:hidden">Next Page</button>', False),
        ("visibility-inherited-hidden", '<div style="visibility:hidden"><button type="button">Next Page</button></div>', False),
        ("visibility-child-visible", '<div style="visibility:hidden"><button type="button" style="visibility: visible">Next Page</button></div>', True),
        ("visibility-collapse", '<div style="visibility:collapse"><span><button type="button">Next Page</button></span></div>', False),
        ("comment-display-none", '<button type="button" style="display:/* off */none">Next Page</button>', False),
        ("later-display-block", '<button type="button" style="display:none; display:inline-block">Next Page</button>', True),
        ("comment-edges", '<button type="button" style="color:red /* display:none */">Next Page</button>', True),
        ("important-wins", '<button type="button" style="display:none!important;display:block">Next Page</button>', False),
        ("important-spaced", '<button type="button" style="display:none ! IMPORTANT ;display:block">Next Page</button>', False),
        ("invalid-value-ignored", '<button type="button" style="display:none;display:bogus">Next Page</button>', False),
        ("multi-keyword-display", '<button type="button" style="display:none;display:inline flow-root">Next Page</button>', True),
        ("visibility-inherit", '<div style="visibility:hidden"><button type="button" style="visibility:inherit">Next Page</button></div>', False),
        ("visibility-unset", '<div style="visibility:hidden"><button type="button" style="visibility:unset">Next Page</button></div>', False),
        ("visibility-revert", '<div style="visibility:hidden"><button type="button" style="visibility:revert">Next Page</button></div>', False),
        ("visibility-initial", '<div style="visibility:hidden"><button type="button" style="visibility:initial">Next Page</button></div>', True),
        ("visibility-invalid", '<div style="visibility:hidden"><button type="button" style="visibility:shown">Next Page</button></div>', False),
        ("fieldset-legend-enabled", '<fieldset disabled><legend><button type="button">Next Page</button></legend></fieldset>', True),
        ("fieldset-second-legend-disabled", '<fieldset disabled><legend>Nav</legend><legend><button type="button">Next Page</button></legend></fieldset>', False),
        ("fieldset-nested-legend-disabled", '<fieldset disabled><div><legend><button type="button">Next Page</button></legend></div></fieldset>', False),
        ("fieldset-disabled", '<fieldset disabled><button type="button">Next Page</button></fieldset>', False),
        ("inert-button", '<button type="button" inert>Next Page</button>', False),
        ("inert-ancestor", '<div inert><button type="button">Next Page</button></div>', False),
        ("aria-disabled", '<button type="button" aria-disabled="true">Next Page</button>', False),
        ("template-button", '<template><button type="button">Next Page</button></template>', False),
        ("unclosed-comment", '<button type="button" style="display:none /* x">Next Page</button>', False),
    ]
    option = _radios(1, ["o1", "o2"])
    checked: list[str] = []
    for name, extra, expected_next in next_variants:
        body = _page_body(_learner_question(1, option), extra=extra)
        _install_page_routes(tc, body)
        result = tc.run(_page_args(json_output=True))
        tag = _assertion_label(tc, f"parser-buttons-{name}", ASSERT_PARITY)
        data = parse_success(tc, result, tag)
        if data.get("has_next_control") is not expected_next or data.get("has_previous_control") is not False:
            raise AssertionError(
                f"{tag}: control flags mismatch: next={data.get('has_next_control')!r} "
                f"expected={expected_next!r}, previous={data.get('has_previous_control')!r}"
            )
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )
        checked.append(name)

    question_button = _learner_question(1, option).replace(
        "<fieldset>", '<div><button type="button">Next Page</button></div><fieldset>', 1
    )
    body = _page_body(question_button, extra='<button type="button" disabled>Next Page</button>')
    _install_page_routes(tc, body)
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "parser-buttons-question-content", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    if data.get("has_next_control") is not False:
        raise AssertionError(f"{tag}: question content button counted as navigation")

    def _page_two(state: dict[str, Any]) -> None:
        state["page"] = 2
        state["frame_page"] = 2
        state["page_state"] = None

    _rewrite_cursor(tc, path, _page_two)
    after_rewrite = path.read_bytes()
    later = _page_body(
        _learner_question(1, option, page=2),
        page=2,
        extra='<button type="button" style="float:left;">Previous Page</button>',
    )
    _install_page_routes(tc, later)
    result = tc.run(_page_args(json_output=True))
    prev_tag = _assertion_label(tc, "parser-buttons-previous", ASSERT_PARITY)
    data = parse_success(tc, result, prev_tag)
    if data.get("has_previous_control") is not True or data.get("has_next_control") is not False:
        raise AssertionError(f"{prev_tag}: previous control mismatch: {data!r}")
    if path.read_bytes() != after_rewrite:
        raise AssertionError("parser-buttons: page reads rewrote the cursor")
    return {"next_variants": checked, "previous_visible": True}


@case(
    "ATT-13-attempt-parser-invalid-view-state",
    "attempt page rejects invalid stored page-state and view fields locally with zero requests",
    "ATT-13",
)
def att_13_attempt_parser_invalid_view_state(tc: Any) -> dict[str, Any]:
    path, _cookies, _secrets, _ = _start_cursor(tc)
    base_raw = path.read_bytes()
    base_state = _decrypt_cursor(tc, path)

    def _variant(name: str, mutate: Any) -> tuple[str, dict[str, Any]]:
        value = copy.deepcopy(base_state)
        mutate(value)
        return name, value

    def _state(value: dict[str, Any], page: int = 2, frame: int = 1, **change: Any) -> None:
        value["page"] = page
        value["frame_page"] = frame
        value["show_incorrect_only"] = "true"
        value["page_state"] = {
            "page": page,
            "scopes": POSTED_SCOPES,
            "page_id": 4242,
            "from_page": 1,
            "from_change": None,
            **(change.get("state") or {}),
        }
        for key in ("tab_id",):
            if key in change:
                value[key] = change[key]

    variants = [
        _variant("gap", lambda s: _state(s, page=3, frame=1, state={"from_page": 1})),
        _variant("scopes-spacing", lambda s: _state(s, state={"scopes": '{"1": ["pagenum"]}'})),
        _variant("page-id-bool", lambda s: _state(s, state={"page_id": True})),
        _variant("page-id-too-large", lambda s: _state(s, state={"page_id": 10**9})),
        _variant("page-zero", lambda s: _state(s, page=0, state={"page": 0})),
        _variant("state-string", lambda s: _state(s, state={}) or s.__setitem__("page_state", "page 2")),
        _variant("view-frame-mismatch", lambda s: _state(s, page=2, frame=2, state={"from_page": 3})),
        _variant("bad-tab", lambda s: s.__setitem__("tab_id", "12a")),
        _variant("bad-show", lambda s: s.__setitem__("show_incorrect_only", "1")),
        _variant("frame-zero", lambda s: s.__setitem__("frame_page", 0)),
    ]
    checked: list[str] = []
    for name, state in variants:
        path.write_bytes(base_raw)
        path.chmod(0o600)
        _rewrite_cursor(tc, path, lambda current, value=state: (current.clear(), current.update(value)))
        raw = path.read_bytes()
        state_after = _decrypt_cursor(tc, path)
        _install_page_routes(tc, _page_body(_learner_question(1, _radios(1, ["o1", "o2"]))))
        result = tc.run(_page_args(json_output=True))
        tag = _assertion_label(tc, f"parser-invalid-view-{name}", ASSERT_INTENTIONAL_DIVERGENCE)
        _assert_start_error(
            tc,
            result,
            f"parser-invalid-view-{name}",
            classification=ASSERT_INTENTIONAL_DIVERGENCE,
            native_code="validation",
            native_message=CHECKPOINT_INVALID_MESSAGE,
            reference_message=REFERENCE_INVALID,
        )
        if result.requests:
            raise AssertionError(f"{tag}: invalid view contacted fixture")
        if path.read_bytes() != raw or _decrypt_cursor(tc, path) != state_after:
            raise AssertionError(f"{tag}: invalid view changed cursor")
        checked.append(name)
    return {"variants": checked, "requests": 0}


@case(
    "ATT-13-attempt-parser-review-boundaries",
    "attempt page enforces token and image-source bounds, one-pass blocks, template forms, Unicode printability and void prompts",
    "ATT-13",
)
def att_13_attempt_parser_review_boundaries(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before = path.read_bytes()

    def _choices(*ids: str) -> list[dict[str, str]]:
        return [{"choice_id": cid, "text": f"Option {cid}"} for cid in ids]

    def _question(
        text: str,
        kind: str,
        supported: bool,
        *,
        choices: list[dict[str, str]] | None = None,
        images: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return {
            "question_id": 101,
            "number": 1,
            "text": text,
            "kind": kind,
            "supported": supported,
            "choices": choices if choices is not None else _choices("o1", "o2"),
            "selected_choice_ids": [],
            "blanks": [],
            "images": images or [],
            "saved": False,
        }

    rejections = [
        (
            "token-19-digit",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["1234567890123456789", "o2"]),
                    prompt="Pick.",
                )
            ),
        ),
        (
            "template-form",
            _page_body(
                _learner_question(1, _radios(1, ["o1", "o2"])),
                extra="<template><form></form></template>",
            ),
        ),
    ]
    for name, body in rejections:
        _install_page_routes(tc, body)
        result = tc.run(_page_args(json_output=True))
        tag = _assertion_label(tc, f"parser-review-reject-{name}", ASSERT_PARITY)
        _assert_start_error(
            tc,
            result,
            f"parser-review-reject-{name}",
            classification=ASSERT_PARITY,
            native_code="validation",
            native_message=NOT_CURRENT_MESSAGE,
            reference_message=NOT_CURRENT_MESSAGE,
        )
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            tag,
            cookies=cookies,
        )

    valid: list[tuple[str, bytes, dict[str, Any]]] = [
        (
            "token-o18",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["o" + "1" * 18, "o2"]),
                    prompt="Pick.",
                )
            ),
            _question("Pick.", "single-choice", True, choices=_choices("o" + "1" * 18, "o2")),
        ),
        (
            "token-numeric18",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["123456789012345678", "o2"]),
                    prompt="Pick.",
                )
            ),
            _question(
                "Pick.",
                "single-choice",
                True,
                choices=_choices("123456789012345678", "o2"),
            ),
        ),
        (
            "block-nested-one-pass",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["o1", "o2"]),
                    prompt='<d2l-html-block html="Inner text"></d2l-html-block>',
                )
            ),
            _question("", "unsupported", False),
        ),
        (
            "block-fallback-text",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["o1", "o2"]),
                    prompt="<d2l-html-block>Fallback text</d2l-html-block>",
                )
            ),
            _question("Fallback text", "single-choice", True),
        ),
        (
            "unicode-pua",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["o1", "o2"]),
                    prompt="<p>code \ue000</p>",
                )
            ),
            _question("", "unsupported", False),
        ),
        (
            "unicode-noncharacter",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["o1", "o2"]),
                    prompt="<p>a\ufdd0b</p>",
                )
            ),
            _question("", "unsupported", False),
        ),
        (
            "unicode-line-separator",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["o1", "o2"]),
                    prompt="<p>a\u2028b</p>",
                )
            ),
            _question("a b", "single-choice", True),
        ),
        (
            "unicode-printable-emoji",
            _page_body(
                _learner_question(
                    1,
                    _radios(1, ["o1", "o2"]),
                    prompt="<p>Smile \U0001f600</p>",
                )
            ),
            _question("Smile \U0001f600", "single-choice", True),
        ),
        (
            "prompt-id-void-image",
            _page_body(
                _learner_question(1, _radios(1, ["o1"]), prompt="").replace(
                    "<fieldset>",
                    '<img id="d2l_read_element_1" src="/x.png" alt="x"><fieldset>',
                    1,
                )
            ),
            _question(
                "[image 1: x]",
                "single-choice",
                True,
                choices=_choices("o1"),
                images=[{"number": 1, "src": "/x.png", "alt": "x"}],
            ),
        ),
    ]
    for url_name, url in [
        ("http-2040", "http://" + "a" * 2040),
        ("https-2040", "https://" + "a" * 2040),
        ("root-slash", "/"),
    ]:
        valid.append(
            (
                f"image-{url_name}",
                _page_body(
                    _learner_question(
                        1,
                        _radios(1, ["o1", "o2"]),
                        prompt=f'<p>Hi <img src="{url}" alt="x"></p>',
                    )
                ),
                _question(
                    "Hi [image 1: x]",
                    "single-choice",
                    True,
                    images=[{"number": 1, "src": url, "alt": "x"}],
                ),
            )
        )
    invalid_urls = [
        ("http-empty", "http://"),
        ("http-2041", "http://" + "a" * 2041),
        ("https-2041", "https://" + "a" * 2041),
    ]
    for url_name, url in invalid_urls:
        valid.append(
            (
                f"image-{url_name}",
                _page_body(
                    _learner_question(
                        1,
                        _radios(1, ["o1", "o2"]),
                        prompt=f'<p>Hi <img src="{url}" alt="x"></p>',
                    )
                ),
                _question(
                    "Hi [image 1: x]",
                    "unsupported",
                    False,
                    images=[{"number": 1, "src": None, "alt": "x"}],
                ),
            )
        )

    for name, body, expected in valid:
        tag = f"parser-review-{name}"
        result = _assert_questions(tc, body, [expected], tag)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            _assertion_label(tc, tag, ASSERT_PARITY),
            cookies=cookies,
        )
        if path.read_bytes() != before:
            raise AssertionError(f"{tag}: page read rewrote the cursor")
    return {"rejections": len(rejections), "variants": len(valid), "requests_each": 2}


@case(
    "ATT-13-attempt-parser-utf8-tag-start-boundaries",
    "attempt page handles UTF-8 characters after tag starts and whitespace-only prompts without byte-slice traps",
    "ATT-13",
)
def att_13_attempt_parser_utf8_tag_start_boundaries(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before = path.read_bytes()

    def _direct(markup: str) -> bytes:
        return _page_body(
            _learner_question(
                1,
                _radios(1, ["o1", "o2"]),
                prompt="",
                extra_before=f'<div id="d2l_read_element_1">{markup}</div>',
            )
        )

    def _wrapped(markup: str) -> bytes:
        return _page_body(
            _learner_question(1, _radios(1, ["o1", "o2"]), prompt=markup)
        )

    variants: list[tuple[str, bytes, dict[str, Any]]] = []

    def _add(
        name: str,
        body: bytes,
        text: str,
        kind: str,
        supported: bool,
    ) -> None:
        variants.append(
            (
                name,
                body,
                {
                    "question_id": 101,
                    "number": 1,
                    "text": text,
                    "kind": kind,
                    "supported": supported,
                    "choices": [
                        {"choice_id": "o1", "text": "Option o1"},
                        {"choice_id": "o2", "text": "Option o2"},
                    ],
                    "selected_choice_ids": [],
                    "blanks": [],
                    "images": [],
                    "saved": False,
                },
            )
        )

    for name, char, text, kind, supported in (
        ("acute", "\u00e9", "\u00e9", "single-choice", True),
        ("cjk", "\u4e00", "\u4e00", "single-choice", True),
        ("emoji", "\U0001f600", "\U0001f600", "single-choice", True),
        ("nbsp", "\u00a0", "", "unsupported", False),
        ("ideographic-space", "\u3000", "", "unsupported", False),
    ):
        markup = f"<p>{char}</p>"
        _add(f"tagstart-{name}", _direct(markup), text, kind, supported)
        _add(
            f"tagstart-{name}-wrapped",
            _wrapped(markup),
            text,
            kind,
            supported,
        )
    _add("ws-nbsp-only", _direct("<p>\u00a0</p>"), "", "unsupported", False)
    _add(
        "ws-ideographic-only",
        _direct("<p>\u3000</p>"),
        "",
        "unsupported",
        False,
    )

    for name, body, expected in variants:
        tag = f"parser-review-utf8-{name}"
        result = _assert_questions(tc, body, [expected], tag)
        assert_requests(
            result,
            [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
            _assertion_label(tc, tag, ASSERT_PARITY),
            cookies=cookies,
        )
        if path.read_bytes() != before:
            raise AssertionError(f"{tag}: page read rewrote the cursor")
    return {
        "variants": [name for name, _body, _expected in variants],
        "requests_each": 2,
    }


@case(
    "ATT-13-quiz-layout-rules",
    "quiz layout rules round-trip and unknown values never grant backward navigation",
    "ATT-13",
)
def att_13_quiz_layout_rules(tc: Any) -> dict[str, Any]:
    for layout, paging, prevent in (("all", 0, False), ("one-way", 1, True)):
        result = tc.run(
            _quiz_create_argv(
                tc,
                "22985",
                name="Practice",
                layout=layout,
                attempts="2",
                dry_run=True,
                json_output=True,
            )
        )
        tag = _assertion_label(tc, f"layout-round-trip-{layout}", ASSERT_PARITY)
        data = parse_success(tc, result, tag)
        payload = data.get("data") if isinstance(data, dict) else None
        if not isinstance(payload, dict) or (
            payload.get("PagingTypeId") != paging
            or payload.get("PreventMovingBackwards") is not prevent
        ):
            raise AssertionError(f"{tag}: layout payload mismatch: {data!r}")
        if result.requests:
            raise AssertionError(f"{tag}: dry-run quiz create contacted fixture")

    cookies, _secrets = seed_cookies(tc)
    course = 3001
    quiz_path = f"/d2l/api/le/1.93/{course}/quizzes/55"
    install_routes(tc, {("GET", quiz_path): json_reply({
        "QuizId": 55,
        "Name": "Midterm",
        "PreventMovingBackwards": True,
        "PagingTypeId": 4,
    })})
    shown = run_quiz_show(tc, str(course), "55", json_output=True)
    shown_tag = _assertion_label(tc, "layout-show-known", ASSERT_PARITY)
    data = parse_success(tc, shown, shown_tag)
    if data.get("quiz", {}).get("Navigation") != {
        "paging_type_id": 4,
        "layout": "Ten questions per page",
        "prevent_moving_backwards": True,
        "save_before_advancing": True,
        "can_revisit_previous_pages": False,
    }:
        raise AssertionError(f"{shown_tag}: known navigation rules mismatch: {data!r}")
    assert_requests(shown, [("GET", quiz_path)], shown_tag, cookies=cookies)

    unknown_cases = [
        (56, 9, "yes"),
        (57, None, None),
        (58, True, "false"),
    ]
    for qid, paging, back in unknown_cases:
        path = f"/d2l/api/le/1.93/{course}/quizzes/{qid}"
        quiz: dict[str, Any] = {"QuizId": qid, "Name": "Quiz"}
        if paging is not None:
            quiz["PagingTypeId"] = paging
        if back is not None:
            quiz["PreventMovingBackwards"] = back
        install_routes(tc, {("GET", path): json_reply(quiz)})
        result = run_quiz_show(tc, str(course), str(qid), json_output=True)
        tag = _assertion_label(tc, f"layout-unknown-{qid}", ASSERT_PARITY)
        data = parse_success(tc, result, tag)
        nav = data.get("quiz", {}).get("Navigation")
        if nav != {
            "paging_type_id": None,
            "layout": "Unknown or classic paging",
            "prevent_moving_backwards": None,
            "save_before_advancing": True,
            "can_revisit_previous_pages": None,
        }:
            raise AssertionError(f"{tag}: unknown navigation rules mismatch: {nav!r}")
        assert_requests(result, [("GET", path)], tag, cookies=cookies)
    return {"known_layouts": ["all", "one-way"], "unknown_cases": len(unknown_cases)}


@case(
    "ATT-14-attempt-parser-mathml",
    "attempt page renders MathML to delimited LaTeX, prefers safe annotations and marks unclear equations unsupported",
    "ATT-14",
)
def att_14_attempt_parser_mathml(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before = path.read_bytes()
    mathml = 'xmlns="http://www.w3.org/1998/Math/MathML"'
    expressions = [
        f'<math {mathml}><msup><mi>x</mi><mn>2</mn></msup><mo>=</mo><mn>16</mn></math>',
        f'<math {mathml}><mfrac><mi>x</mi><mn>2</mn></mfrac></math>',
        "<math><msqrt><mn>8</mn></msqrt></math>",
        "<math><mroot><mi>x</mi><mn>3</mn></mroot></math>",
        "<math><mroot><mi>x</mi><mrow><mo>[</mo><mi>n</mi><mo>]</mo></mrow></mroot></math>",
        "<math><msub><mi>a</mi><mi>n</mi></msub></math>",
        "<math><msubsup><mi>x</mi><mi>i</mi><mn>2</mn></msubsup></math>",
        "<math><msup><mrow><mi>x</mi><mo>+</mo><mn>1</mn></mrow><mn>2</mn></msup></math>",
        "<math><msup><mi>xy</mi><mn>2</mn></msup><msup><mn>10</mn><mn>3</mn></msup></math>",
        '<math><mfenced><mfrac linethickness="0"><mn>5</mn><mn>2</mn></mfrac></mfenced></math>',
        '<math><mfrac linethickness="0px"><mi>n</mi><mi>k</mi></mfrac><mfrac linethickness="2"><mn>1</mn><mn>2</mn></mfrac></math>',
        "<math><mi>n</mi><mtext> is even</mtext></math>",
        "<math><mi>x</mi><mtext> </mtext><mi>y</mi></math>",
        '<math><ms>a</ms><mo>+</mo><ms lquote="\'" rquote="\'">b</ms></math>',
        "<math><mn>2</mn><mo>&#x2062;</mo><mn>3</mn></math>",
        "<math><munderover><mo>∑</mo><mrow><mi>i</mi><mo>=</mo><mn>1</mn></mrow><mi>n</mi></munderover></math>",
        "<math><mover><mi>x</mi><mo>¯</mo></mover><munder><mi>y</mi><mo>_</mo></munder></math>",
        "<math><mi>sin</mi><mi>θ</mi><mo>+</mo><mi>log</mi><mi>x</mi></math>",
        "<math><mi>f</mi><mo>&#x2061;</mo><mfenced><mi>a</mi><mi>b</mi></mfenced></math>",
        '<math><mfenced open="[" close="}" separators=";"><mi>a</mi><mi>b</mi><mi>c</mi></mfenced></math>',
        "<math><mn>50</mn><mo>%</mo><mtext>of</mtext><mspace/><mi>$</mi><mphantom><mi>z</mi></mphantom></math>",
        "<math><mtable><mtr><mtd><mn>1</mn></mtd><mtd><mn>0</mn></mtd></mtr>"
        "<mtr><mtd><mn>0</mn></mtd><mtd><mn>1</mn></mtd></mtr></mtable></math>",
        '<math display="block"><mn>1</mn></math>',
        '<math><semantics><mrow><mi>x</mi></mrow><annotation encoding="application/x-tex">\\frac{a}{b}</annotation></semantics></math>',
        '<math><semantics><mrow><mi>x</mi><mo>+</mo><mi>y</mi></mrow><annotation encoding="text/plain">ex</annotation></semantics></math>',
        '<math><semantics><mrow><mi>x</mi><mo>+</mo><mi>y</mi></mrow><annotation encoding="application/x-tex">x% comment</annotation></semantics></math>',
        '<math><semantics><mi>x</mi><annotation encoding="latex">50\\% \\{a\\} \\$</annotation></semantics></math>',
        "<p>Before <math><mi>x</mi><mglyph></mglyph></math> after</p>",
        "<p>Before <math>loose text<mi>x</mi></math> after</p>",
        "<p>Before <math></math> after</p>",
        '<p>Before <math><mtable><mtr><mtd rowspan="2"><mi>a</mi></mtd></mtr></mtable></math> after</p>',
        '<p>Before <m:math xmlns:m="http://www.w3.org/1998/Math/MathML"><m:mi>x</m:mi></m:math> after</p>',
    ]
    expected_texts = [
        r"\( x^{2}=16 \)",
        r"\( \frac{x}{2} \)",
        r"\( \sqrt{8} \)",
        r"\( \sqrt[{3}]{x} \)",
        r"\( \sqrt[{[n]}]{x} \)",
        r"\( a_{n} \)",
        r"\( x_{i}^{2} \)",
        r"\( {x+1}^{2} \)",
        r"\( {xy}^{2}{10}^{3} \)",
        r"\( (\genfrac{}{}{0pt}{}{5}{2}) \)",
        r"\( \genfrac{}{}{0pt}{}{n}{k}\frac{1}{2} \)",
        r"\( n\text{ is even} \)",
        r"\( x y \)",
        r"""\( \text{"a"}+\text{'b'} \)""",
        r"\( 2\cdot 3 \)",
        r"\( ∑_{i=1}^{n} \)",
        r"\( \overset{¯}{x}\underset{\_}{y} \)",
        r"\( \sin θ+\log x \)",
        r"\( f(a,b) \)",
        r"\( [a;b;c\} \)",
        r"\( 50\%\text{of} \$ \)",
        r"\( \begin{matrix}1 & 0 \\ 0 & 1\end{matrix} \)",
        r"\[ 1 \]",
        r"\( \frac{a}{b} \)",
        r"\( x+y \)",
        r"\( x+y \)",
        r"\( 50\% \{a\} \$ \)",
        "Before after",
        "Before after",
        "Before after",
        "Before after",
        "Before x after",
    ]
    questions = []
    for idx, expression in enumerate(expressions, 1):
        prompt = expression if expression.startswith("<p>") else f"<p>{expression}</p>"
        questions.append(
            _learner_question(idx, _radios(idx, ["o1", "o2"]), prompt=prompt)
        )
    _install_page_routes(tc, _page_body("".join(questions)))
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "media-mathml", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    got = data.get("questions", [])
    if len(got) != len(expected_texts):
        raise AssertionError(f"{tag}: question count mismatch")
    for idx, (question, expected) in enumerate(zip(got, expected_texts, strict=True), 1):
        supported = idx <= 27
        expected_kind = "single-choice" if supported else "unsupported"
        if (
            question.get("text") != expected
            or question.get("kind") != expected_kind
            or question.get("supported") is not supported
        ):
            raise AssertionError(
                f"{tag}: question {idx} mismatch: {question!r} expected text={expected!r}"
            )
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        tag,
        cookies=cookies,
    )
    if path.read_bytes() != before:
        raise AssertionError(f"{tag}: page read rewrote the cursor")
    return {"expressions": len(expressions), "requests": 2}


@case(
    "ATT-14-attempt-parser-math-boundaries",
    "attempt page validates zero thickness, multibyte MathML separators and trailing backslash annotations",
    "ATT-14",
)
def att_14_attempt_parser_math_boundaries(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before = path.read_bytes()
    variants = [
        (
            "zero-space",
            '<p><math><mfrac linethickness="0 px"><mn>1</mn><mn>2</mn></mfrac></math></p>',
            r"\( \frac{1}{2} \)",
        ),
        (
            "zero-extra",
            '<p><math><mfrac linethickness="0pxextra"><mn>1</mn><mn>2</mn></mfrac></math></p>',
            r"\( \frac{1}{2} \)",
        ),
        (
            "fenced-ellipsis",
            '<p><math><mfenced separators="…"><mn>1</mn><mn>2</mn></mfenced></math></p>',
            r"\( (1…2) \)",
        ),
        (
            "fenced-a-ellipsis",
            '<p><math><mfenced separators="a…"><mn>1</mn><mn>2</mn><mn>3</mn></mfenced></math></p>',
            r"\( (1a2…3) \)",
        ),
        (
            "annotation-trailing-backslash",
            '<p><math><semantics><mi>x</mi>'
            '<annotation encoding="application/x-tex">x\\</annotation></semantics></math></p>',
            r"\( x\ \)",
        ),
    ]
    questions = []
    expected = []
    for idx, (name, prompt, text) in enumerate(variants, 1):
        questions.append(
            _learner_question(idx, _radios(idx, ["o1", "o2"]), prompt=prompt)
        )
        expected.append(
            {
                "question_id": 100 + idx,
                "number": idx,
                "text": text,
                "kind": "single-choice",
                "supported": True,
                "choices": [
                    {"choice_id": "o1", "text": "Option o1"},
                    {"choice_id": "o2", "text": "Option o2"},
                ],
                "selected_choice_ids": [],
                "blanks": [],
                "images": [],
                "saved": False,
            }
        )
    result = _assert_questions(
        tc,
        _page_body("".join(questions)),
        expected,
        "parser-review-math-boundaries",
    )
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        _assertion_label(tc, "parser-review-math-boundaries", ASSERT_PARITY),
        cookies=cookies,
    )
    if path.read_bytes() != before:
        raise AssertionError("parser-review-math-boundaries: page read rewrote the cursor")
    return {"variants": [name for name, _prompt, _text in variants], "requests": 2}


def _block(content: str) -> str:
    from html import escape

    return (
        '<div class="d2l-htmlblock-untrusted">'
        f'<d2l-html-block html="{escape(content, quote=True)}"></d2l-html-block></div>'
    )


def _block_radios(number: int, options: dict[str, str]) -> str:
    group = f"tAtom{200 + number}_300"
    return "<table>" + "".join(
        f'<tr><td><input type="radio" name="{group}" id="{group}_{value}_id" value="{value}"></td>'
        f"<td>{_block(content)}</td></tr>"
        for value, content in options.items()
    ) + "</table>"


def _block_checkboxes(number: int, options: dict[str, str]) -> str:
    group = f"tAtom{200 + number}_300"
    return "<table>" + "".join(
        f'<tr><td><input type="checkbox" name="{group}_{option}" id="{group}_{option}_id" value="1"></td>'
        f'<td><label for="{group}_{option}_id">{_block(content)}</label></td></tr>'
        for option, content in options.items()
    ) + "</table>"


@case(
    "ATT-14-attempt-parser-images-and-media",
    "attempt page numbers images in reading order, keeps safe external addresses and reports invalid or unrendered media",
    "ATT-14",
)
def att_14_attempt_parser_images_and_media(tc: Any) -> dict[str, Any]:
    path, cookies, _secrets, _ = _start_cursor(tc)
    before = path.read_bytes()
    attached_src = (
        "/d2l/common/viewFile.d2lfile/Content/c2hhcGVz/shape.png?ou=10"
    )
    attached = (
        '<div class="dco d2l-quiz-image-container"><div class="dco_c">'
        f'<div style="text-align:center"><img alt="" src="{attached_src}"></div>'
        "</div></div>"
    )

    def _attached(question: str) -> str:
        return question.replace(
            "<div><d2l-html-block", attached + "<div><d2l-html-block", 1
        )

    questions = [
        _attached(
            _learner_question(
                1,
                _block_radios(
                    1,
                    {
                        "o1": "<p>Triangle</p>",
                        "o2": '<p><img src="/content/enforced/10-x/sq.png" alt="Square"></p>',
                    },
                ),
                prompt="<p>Which shape is shown?</p>",
            )
        ),
        _learner_question(
            2,
            _block_checkboxes(
                2,
                {
                    "o1": '<p><img src="/content/enforced/10/sq.png" alt="Square"></p>',
                    "o2": '<p><img src="/content/enforced/10/circle.png"></p>',
                    "o3": '<p>None of <img src="/content/enforced/10/circle.png"> these</p>',
                },
            ),
            prompt='<p><img src="/content/enforced/10/tri.png"></p>',
        ),
        _attached(
            _learner_question(3, _radios(3, ["o1", "o2"]), prompt="<p></p>")
        ),
        _learner_question(
            4,
            _segment(
                '<img src="/content/enforced/10/eq.png" alt="x squared"> is'
            )
            + _blank(4, "601"),
            prompt="",
        ),
    ]
    invalid_images = [
        '<img src="data:image/png;base64,iVBORw0KGgo=">',
        '<img src="tri.png">',
        '<img src="//cdn.example/tri.png">',
        '<img src="javascript:void(0)">',
        '<img src="/a\\b.png">',
        '<img src="/two words.png">',
        "<img>",
        '<img src="/content/tri.png" alt="bad\x1bthing">',
        '<img src="/content/../fig.png" alt="fig">',
        '<img src="https://lms.example/content/%2E%2E/fig.png" alt="fig">',
        '<img src="/content/./fig.png" alt="fig">',
    ]
    for number, image in enumerate(invalid_images, start=5):
        questions.append(
            _learner_question(
                number,
                _radios(number, ["o1", "o2"]),
                prompt=f"<p>Which? {image}</p>",
            )
        )
    questions.append(
        _learner_question(
            16,
            _radios(16, ["o1", "o2"]),
            prompt='<p><img src="https://cdn.example/tri.png"></p>',
        )
    )
    media_prompts = [
        f'<p>Solve <math xmlns="http://www.w3.org/1998/Math/MathML"><mi>x</mi><mglyph></mglyph></math></p>',
        '<p>Solve <m:math xmlns:m="http://www.w3.org/1998/Math/MathML"><m:mi>x</m:mi></m:math></p>',
        '<p>Read <svg viewBox="0 0 1 1"><text>x</text></svg></p>',
        "<p>Watch <video></video></p>",
        "<p>Open <object></object></p>",
        '<p>Read <image src="/content/enforced/10/graph.png" alt="graph"></p>',
        '<p>Read <picture><source srcset="/content/a.webp"><img src="/content/a.png" alt="a"></picture></p>',
        '<p>Pick <button type="button"><img src="/content/a.png"></button></p>',
    ]
    for number, prompt in enumerate(media_prompts, start=17):
        questions.append(
            _learner_question(number, _radios(number, ["o1", "o2"]), prompt=prompt)
        )
    questions.append(
        _learner_question(
            25,
            _radios(25, ["o1", "o2"]),
            prompt=(
                '<p>Which shape?</p><img src="/content/a.png" alt="a">'
                '<noscript><img src="/content/a.png" alt="a"></noscript>'
            ),
        )
    )
    questions.append(
        _learner_question(26, _radios(26, ["o1", "o2"])).replace(
            "<fieldset>",
            '<div><img src="/content/enforced/10/hint.png"></div><fieldset>',
            1,
        )
    )
    questions.append(
        _learner_question(
            27, _radios(27, ["o1", "o2"]), prompt="<p>Which shape?</p>"
        ).replace(
            "<div><d2l-html-block",
            attached.replace("<img", "\u202e<img") + "<div><d2l-html-block",
            1,
        )
    )
    _install_page_routes(tc, _page_body("".join(questions)))
    result = tc.run(_page_args(json_output=True))
    tag = _assertion_label(tc, "media-images", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    got = data.get("questions", [])
    if len(got) != 27:
        raise AssertionError(f"{tag}: question count mismatch: {len(got)}")
    expected = {
        1: ("single-choice", True, "[image 1] Which shape is shown?", [
            {"number": 1, "src": attached_src, "alt": ""},
            {"number": 2, "src": "/content/enforced/10-x/sq.png", "alt": "Square"},
        ]),
        2: ("multi-select", True, "[image 1]", [
            {"number": 1, "src": "/content/enforced/10/tri.png", "alt": ""},
            {"number": 2, "src": "/content/enforced/10/sq.png", "alt": "Square"},
            {"number": 3, "src": "/content/enforced/10/circle.png", "alt": ""},
            {"number": 4, "src": "/content/enforced/10/circle.png", "alt": ""},
        ]),
        3: ("unsupported", False, "", [
            {"number": 1, "src": attached_src, "alt": ""},
        ]),
        4: ("fill-blank", True, "[image 1: x squared] is (blank 1)", [
            {"number": 1, "src": "/content/enforced/10/eq.png", "alt": "x squared"},
        ]),
        16: ("single-choice", True, "[image 1]", [
            {"number": 1, "src": "https://cdn.example/tri.png", "alt": ""},
        ]),
        17: ("unsupported", False, "Solve", []),
        18: ("unsupported", False, "Solve x", []),
        19: ("unsupported", False, "Read x", []),
        20: ("unsupported", False, "Watch", []),
        21: ("unsupported", False, "Open", []),
        22: ("unsupported", False, "Read", []),
        23: ("unsupported", False, "Read [image 1: a]", [
            {"number": 1, "src": "/content/a.png", "alt": "a"},
        ]),
        24: ("unsupported", False, "Pick", []),
        25: ("single-choice", True, "Which shape? [image 1: a]", [
            {"number": 1, "src": "/content/a.png", "alt": "a"},
        ]),
        26: ("unsupported", False, "Pick the right answer.", []),
        27: ("unsupported", False, "Which shape?", [
            {"number": 1, "src": attached_src, "alt": ""},
        ]),
    }
    for number in range(5, 16):
        expected[number] = (
            "unsupported",
            False,
            "Which? [image 1]" if number not in (12, 13, 14, 15) else (
                "Which? [image 1]" if number == 12 else "Which? [image 1: fig]"
            ),
            [
                {
                    "number": 1,
                    "src": "/content/tri.png" if number == 12 else None,
                    "alt": "" if number in (5, 6, 7, 8, 9, 10, 11, 12) else "fig",
                }
            ],
        )
    for number in range(1, 28):
        question = got[number - 1]
        kind, supported, text, images = expected[number]
        if (
            question.get("kind") != kind
            or question.get("supported") is not supported
            or question.get("text") != text
            or question.get("images") != images
        ):
            raise AssertionError(
                f"{tag}: question {number} mismatch: {question!r} expected "
                f"kind={kind} supported={supported} text={text!r} images={images!r}"
            )
    q1 = got[0]
    if q1.get("choices") != [
        {"choice_id": "o1", "text": "Triangle"},
        {"choice_id": "o2", "text": "[image 2: Square]"},
    ]:
        raise AssertionError(f"{tag}: question 1 choices mismatch: {q1.get('choices')!r}")
    q2 = got[1]
    if [choice["text"] for choice in q2.get("choices", [])] != [
        "[image 2: Square]",
        "[image 3]",
        "None of [image 4] these",
    ]:
        raise AssertionError(f"{tag}: question 2 choices mismatch: {q2.get('choices')!r}")
    if got[3].get("blanks") != [
        {"blank_id": "601", "number": 1, "value": ""}
    ]:
        raise AssertionError(f"{tag}: question 4 blanks mismatch: {got[3]!r}")
    assert_requests(
        result,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1, 30))],
        tag,
        cookies=cookies,
    )
    if path.read_bytes() != before:
        raise AssertionError(f"{tag}: page read rewrote the cursor")
    return {"questions": 27, "requests": 2}
