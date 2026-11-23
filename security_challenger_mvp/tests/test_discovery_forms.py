"""Tests for form/input extraction (injection-point discovery)."""

from challenger.discovery.forms import FormExtractor, FormInfo, InputField


def test_extracts_form_with_action_method_and_inputs():
    html = """
    <html><body>
      <form action="/login" method="post">
        <input type="text" name="username" value="">
        <input type="password" name="password">
        <input type="hidden" name="csrf" value="abc123">
        <input type="submit" value="Log in">
      </form>
    </body></html>
    """
    ex = FormExtractor(base_url="https://lab.test/", source_url="https://lab.test/")
    ex.feed(html)
    assert len(ex.forms) == 1
    form = ex.forms[0]
    assert form.action == "https://lab.test/login"
    assert form.method == "POST"
    names = [(i.name, i.type) for i in form.inputs]
    assert ("username", "text") in names
    assert ("password", "password") in names
    assert ("csrf", "hidden") in names
    # submit buttons without a name carry no injectable value
    assert all(i.name for i in form.inputs)


def test_form_without_action_defaults_to_page_url():
    html = '<form method="get"><input name="q"></form>'
    ex = FormExtractor(base_url="https://lab.test/search", source_url="https://lab.test/search")
    ex.feed(html)
    assert ex.forms[0].action == "https://lab.test/search"
    assert ex.forms[0].method == "GET"


def test_relative_action_resolved_against_base():
    html = '<form action="do.php" method="GET"><input name="a"></form>'
    ex = FormExtractor(base_url="https://lab.test/app/page", source_url="https://lab.test/app/page")
    ex.feed(html)
    assert ex.forms[0].action == "https://lab.test/app/do.php"


def test_inputs_without_name_are_skipped():
    html = '<form action="/x"><input type="text"><input name="real"></form>'
    ex = FormExtractor(base_url="https://lab.test/", source_url="https://lab.test/")
    ex.feed(html)
    assert [i.name for i in ex.forms[0].inputs] == ["real"]


def test_select_and_textarea_are_collected_as_inputs():
    html = """
    <form action="/profile" method="post">
      <select name="country"><option>us</option></select>
      <textarea name="bio"></textarea>
    </form>
    """
    ex = FormExtractor(base_url="https://lab.test/", source_url="https://lab.test/")
    ex.feed(html)
    names = [(i.name, i.type) for i in ex.forms[0].inputs]
    assert ("country", "select") in names
    assert ("bio", "textarea") in names


def test_multiple_forms_on_one_page():
    html = """
    <form action="/a"><input name="x"></form>
    <form action="/b" method="post"><input name="y"><input name="z"></form>
    """
    ex = FormExtractor(base_url="https://lab.test/", source_url="https://lab.test/")
    ex.feed(html)
    assert len(ex.forms) == 2
    assert ex.forms[0].action == "https://lab.test/a"
    assert ex.forms[1].method == "POST"
    assert [i.name for i in ex.forms[1].inputs] == ["y", "z"]


def test_javascript_and_mailto_actions_are_ignored():
    html = '<form action="javascript:void(0)"><input name="x"></form>'
    ex = FormExtractor(base_url="https://lab.test/", source_url="https://lab.test/")
    ex.feed(html)
    assert ex.forms[0].action == "https://lab.test/"


def test_form_info_records_source_url():
    html = '<form action="/a"><input name="x"></form>'
    ex = FormExtractor(base_url="https://lab.test/p", source_url="https://lab.test/p")
    ex.feed(html)
    assert ex.forms[0].source_url == "https://lab.test/p"
