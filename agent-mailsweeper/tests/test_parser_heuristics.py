from helpers import make_email

from mailsweeper.heuristics import analyze, base_domain, matches_list
from mailsweeper.parser import parse_email


def test_parse_basic_fields_and_auth():
    raw = make_email(extra_headers={"List-Unsubscribe": "<https://tienda.com/baja>"})
    e = parse_email(raw, 1, "INBOX")
    assert e.from_addr == "ofertas@tienda.com"
    assert e.from_name == "Tienda"
    assert e.subject == "Rebajas"
    assert e.auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert e.list_unsubscribe
    assert analyze(e).bulk


def test_only_topmost_authentication_results_is_trusted():
    raw = make_email(
        auth="mx.mio.com; spf=fail; dkim=fail; dmarc=fail",
        extra_headers={"Authentication-Results": "falso.com; spf=pass; dkim=pass; dmarc=pass"},
    )
    e = parse_email(raw, 1, "INBOX")
    assert e.auth["dmarc"] == "fail"
    s = analyze(e)
    assert s.auth_failed and s.risk >= 7


def test_html_links_and_deceptive_link_detection():
    html = '<p>Verifica tu cuenta</p><a href="http://login-banco.xyz/a">https://www.banco.com.mx/login</a>'
    e = parse_email(make_email(from_="Banco <alertas@banco.com.mx>", html=html), 1, "INBOX")
    assert any(l.domain == "login-banco.xyz" for l in e.links)
    s = analyze(e)
    assert any("enlace engañoso" in i for i in s.items)


def test_tracking_links_with_plain_text_are_not_deceptive():
    html = '<a href="https://click.sendgrid.net/x">Ver ofertas</a>'
    e = parse_email(make_email(html=html), 1, "INBOX")
    assert not any("engañoso" in i for i in analyze(e).items)


def test_spoofed_display_name_freemail_and_dangerous_attachment():
    raw = make_email(
        from_='"soporte@paypal.com" <cuenta.paypal.soporte@gmail.com>',
        attachments=[("factura.pdf.exe", b"MZ")],
    )
    s = analyze(parse_email(raw, 1, "INBOX"))
    text = " ".join(s.items)
    assert "otra dirección" in text
    assert "correo gratuito" in text
    assert "adjunto peligroso" in text


def test_reply_to_mismatch():
    raw = make_email(extra_headers={"Reply-To": "cobros@otro-sitio.ru"})
    assert any("Reply-To" in i for i in analyze(parse_email(raw, 1, "INBOX")).items)


def test_base_domain_and_lists():
    assert base_domain("mail.banco.com.mx") == "banco.com.mx"
    assert base_domain("a.b.example.com") == "example.com"
    assert matches_list("x@news.tienda.com", ["@tienda.com"])
    assert not matches_list("x@mitienda.com", ["@tienda.com"])
    assert matches_list("jefe@empresa.com", ["jefe@empresa.com"])


def test_malformed_message_does_not_crash():
    e = parse_email(b"From: <<<roto\r\nSubject: =?utf-8?B?????\r\n\r\ncuerpo", 1, "INBOX")
    assert e.uid == 1
    analyze(e)
