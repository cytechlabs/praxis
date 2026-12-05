"""PR-78 - what the RPM repository metadata readers accept as XML.

The primary package list is held to a decompressed byte limit before the parser
sees it, neither RPM XML document may declare a document type or entity,
processed package elements are released, and decoding failures give no manifest.
Every input is small and benign; limits and chunk sizes are lowered to meet it,
and decoder failures are injected.
"""

from __future__ import annotations

import gzip
import io
import zlib
from xml.etree import ElementTree
from xml.parsers import expat

import pytest

from app.services import application_mapping_service as mappings
from app.services import grafana_update_service as grafana
from app.services import vendor_artifact_service as artifacts
from tests.helpers.vendor_repo import VendorRepository, signing_key

IDENTITY = artifacts.Identity("rpm", "grafana", "11.6.14-1", 0, "x86_64")
DIGEST = "a" * 64
REFUSED = "declares a document type or entity"
TOO_LARGE = "larger than allowed"
ENCODING = "unsupported encoding"
REAL_PARSER = expat.ParserCreate


def package(name):
    return (
        f'<package type="rpm"><name>{name}</name><arch>x86_64</arch>'
        '<version epoch="0" ver="11.6.14" rel="1"/>'
        f'<checksum type="sha256">{DIGEST}</checksum>'
        f'<size package="12"/><location href="Packages/{name}.rpm"/></package>'
    )


def primary(*names, prolog='<?xml version="1.0" encoding="UTF-8"?>\n'):
    listed = "".join(package(n) for n in names or ("grafana",))
    return (
        f'{prolog}<metadata xmlns="http://linux.duke.edu/metadata/common">'
        f"{listed}</metadata>"
    ).encode()


def repomd(prolog='<?xml version="1.0" encoding="UTF-8"?>\n'):
    return (
        f'{prolog}<repomd xmlns="http://linux.duke.edu/metadata/repo">'
        f'<data type="primary"><checksum type="sha256">{DIGEST}</checksum>'
        '<location href="repodata/primary.xml.gz"/><size>12</size></data></repomd>'
    ).encode()


def entry(tmp_path, body):
    path = tmp_path / "primary.xml.gz"
    path.write_bytes(gzip.compress(body, mtime=0))
    return artifacts._rpm_entry(path, IDENTITY)


def refusal(call):
    with pytest.raises(artifacts.ArtifactError) as caught:
        call()
    assert caught.value.code == artifacts.INVALID
    return caught.value.message


class Recorded(io.BytesIO):
    """A source that counts what has been taken from it."""

    taken = 0

    def read(self, count=-1):
        data = super().read(count)
        self.taken += len(data)
        return data


class Delivery:
    """The real expat parser, recording each call that gives it input."""

    parser: expat.XMLParserType
    calls: list

    def __init__(self, calls, *args, **kw):
        self.__dict__.update(parser=REAL_PARSER(*args, **kw), calls=calls)

    def __setattr__(self, name, value):
        setattr(self.parser, name, value)

    def Parse(self, data, final):  # pylint: disable=invalid-name
        self.calls.append((bytes(data), final))
        return self.parser.Parse(data, final)


@pytest.fixture
def delivered(monkeypatch):
    calls = []
    monkeypatch.setattr(
        artifacts.expat, "ParserCreate", lambda *a, **kw: Delivery(calls, *a, **kw)
    )
    return calls


# -- ordinary metadata -------------------------------------------------------------


def test_ordinary_metadata_is_read(tmp_path):
    assert entry(tmp_path, primary("other", "grafana")) == (
        "Packages/grafana.rpm",
        DIGEST,
        12,
    )
    assert artifacts._repomd_primary(repomd()) == (
        "repodata/primary.xml.gz",
        DIGEST,
        12,
    )


@pytest.mark.parametrize(
    "prolog",
    ["", "<!-- generated -->\n<?generator test?>\n"],
    ids=["bare", "comment-and-instruction"],
)
def test_an_ordinary_prolog_is_accepted(tmp_path, prolog):
    assert entry(tmp_path, primary(prolog=prolog))[1] == DIGEST
    assert artifacts._repomd_primary(repomd(prolog))[1] == DIGEST


def test_utf16_metadata_is_read(tmp_path):
    body = primary(prolog="").decode().encode("utf-16")
    assert entry(tmp_path, body)[1] == DIGEST


def test_a_list_of_many_chunks_is_read(tmp_path):
    names = [f"other-{n}" for n in range(1000)] + ["grafana"]
    body = primary(*names)
    assert len(body) > 2 * artifacts._XML_CHUNK
    assert entry(tmp_path, body)[0] == "Packages/grafana.rpm"


def test_a_root_element_may_start_anywhere_within_the_limit(tmp_path):
    prolog = f"<!--{'x' * (3 * artifacts._XML_CHUNK)}-->\n"
    assert entry(tmp_path, primary(prolog=prolog))[1] == DIGEST
    assert artifacts._repomd_primary(repomd(prolog))[1] == DIGEST


def test_the_tree_is_the_one_elementtree_builds():
    body = (
        b'<a xmlns="urn:one" xmlns:t="urn:two" xml:lang="en" t:k="v" plain="p">'
        b"head &amp; <t:b>in<![CDATA[<side>]]></t:b> tail<!-- note --><c/></a>"
    )
    [*_, (root, last)] = artifacts._xml_elements(io.BytesIO(body), len(body))
    assert root is last
    assert ElementTree.tostring(root) == ElementTree.tostring(
        ElementTree.fromstring(body)
    )


def test_an_unlisted_package_is_still_missing(tmp_path):
    with pytest.raises(artifacts.ArtifactError) as caught:
        entry(tmp_path, primary("other"))
    assert caught.value.code == artifacts.MISSING


# -- the decompressed byte limit ---------------------------------------------------


@pytest.mark.parametrize("chunk", [1, 37, 256])
def test_a_list_of_exactly_the_limit_streams_to_the_parser(
    tmp_path, monkeypatch, delivered, chunk
):
    body = primary("other", "other-2", "grafana")
    monkeypatch.setattr(artifacts, "_XML_CHUNK", chunk)
    monkeypatch.setattr(artifacts, "_MAX_INDEX_OPEN", len(body))
    assert entry(tmp_path, body)[0] == "Packages/grafana.rpm"
    given = [data for data, _final in delivered if data]
    assert len(given) > 1 and max(map(len, given)) <= chunk
    assert b"".join(given) == body
    assert delivered[-1] == (b"", True)


@pytest.mark.parametrize("chunk", [1, 37, 256])
@pytest.mark.parametrize("excess", [1, 100])
def test_a_list_over_the_limit_is_refused_before_the_excess_is_delivered(
    monkeypatch, delivered, chunk, excess
):
    source = Recorded(primary("other", "other-2", "grafana"))
    limit = len(source.getvalue()) - excess
    monkeypatch.setattr(artifacts, "_XML_CHUNK", chunk)
    message = refusal(lambda: list(artifacts._xml_elements(source, limit)))
    assert TOO_LARGE in message
    given = [data for data, _final in delivered if data]
    assert len(given) > 1
    joined = b"".join(given)
    assert len(joined) <= limit and source.getvalue().startswith(joined)
    assert not any(final for _data, final in delivered)
    assert source.taken <= limit + 1


def test_trailing_bytes_count_toward_the_limit(tmp_path, monkeypatch):
    body = primary()
    monkeypatch.setattr(artifacts, "_MAX_INDEX_OPEN", len(body))
    assert TOO_LARGE in refusal(lambda: entry(tmp_path, body + b"\n"))


def test_the_signed_index_keeps_its_own_limit(monkeypatch):
    body = repomd()
    monkeypatch.setattr(artifacts, "_MAX_SIGNED", len(body))
    assert artifacts._repomd_primary(body)[1] == DIGEST
    monkeypatch.setattr(artifacts, "_MAX_SIGNED", len(body) - 1)
    assert TOO_LARGE in refusal(lambda: artifacts._repomd_primary(body))


# -- parser policy -----------------------------------------------------------------


@pytest.mark.parametrize(
    "declaration",
    [
        "<!DOCTYPE {root}>",
        '<!DOCTYPE {root} SYSTEM "unused.dtd">',
        '<!DOCTYPE {root} [<!ENTITY label "text">]>',
    ],
    ids=["bare", "external-identifier", "internal-entity"],
)
@pytest.mark.parametrize("document", ["metadata", "repomd"])
@pytest.mark.parametrize("chunk", [1, 64 * 1024])
@pytest.mark.parametrize("padding", [0, 70 * 1024], ids=["early", "late"])
def test_a_declaration_is_refused_before_any_element(
    tmp_path, monkeypatch, document, declaration, chunk, padding
):
    class Unreachable(ElementTree.TreeBuilder):
        def start(self, tag, attrs):
            raise AssertionError("an element of a declared document was built")

    monkeypatch.setattr(artifacts.ElementTree, "TreeBuilder", Unreachable)
    monkeypatch.setattr(artifacts, "_XML_CHUNK", chunk if not padding else 4096)
    prolog = f"<!--{'x' * padding}-->{declaration.format(root=document)}\n"
    if document == "metadata":
        message = refusal(lambda: entry(tmp_path, primary(prolog=prolog)))
    else:
        message = refusal(lambda: artifacts._repomd_primary(repomd(prolog)))
    assert REFUSED in message


def test_a_declaration_in_utf16_is_refused(tmp_path):
    body = primary(prolog="<!DOCTYPE metadata>\n").decode().encode("utf-16")
    assert REFUSED in refusal(lambda: entry(tmp_path, body))


@pytest.mark.parametrize(
    "body",
    [b"", b"plain text", b"<metadata><package></metadata>", b"<metadata>"],
    ids=["empty", "not-xml", "mismatched-tag", "cut-short"],
)
def test_unreadable_xml_is_still_a_parse_error(tmp_path, body):
    with pytest.raises(ElementTree.ParseError):
        entry(tmp_path, body)
    with pytest.raises(ElementTree.ParseError):
        artifacts._repomd_primary(body)


@pytest.mark.parametrize("encoding", ["x-no-such-encoding", "shift_jis"])
def test_an_unsupported_encoding_is_invalid(tmp_path, encoding):
    prolog = f'<?xml version="1.0" encoding="{encoding}"?>\n'
    assert ENCODING in refusal(lambda: entry(tmp_path, primary(prolog=prolog)))
    assert ENCODING in refusal(lambda: artifacts._repomd_primary(repomd(prolog)))


# -- the public failure contract ---------------------------------------------------


@pytest.fixture
def repository(monkeypatch):
    """A signed synthetic RPM repository behind the product's own checks."""
    published = VendorRepository()
    published.publish("rpm", "grafana", IDENTITY.version, IDENTITY.architecture)
    monkeypatch.setattr(artifacts, "fetch", published.fetch)
    artifacts.forget()
    cfg = dict(grafana.config(mappings.get_mapping("grafana"))["artifact"])
    _home, fingerprint, public = signing_key()
    cfg.update(signing_key=public.splitlines(), signing_fingerprints=[fingerprint])
    yield cfg
    artifacts.forget()


def test_the_synthetic_repository_gives_a_manifest(repository):
    assert artifacts.obtain(repository, IDENTITY).identity == IDENTITY


def failing(error):
    def fail(*_args, **_kw):
        raise error

    return fail


def test_a_decompression_failure_is_invalid(repository, monkeypatch):
    class Broken(io.BytesIO):
        read = failing(zlib.error("injected"))

    monkeypatch.setattr(artifacts, "_opened", lambda _path: Broken())
    message = refusal(lambda: artifacts.obtain(repository, IDENTITY))
    assert message.startswith("the package list cannot be read")


@pytest.mark.parametrize("error", [LookupError, ValueError])
@pytest.mark.parametrize("document", [1, 2], ids=["repomd", "metadata"])
def test_a_decoder_failure_is_invalid(repository, monkeypatch, error, document):
    made = []

    def parser(*args, **kw):
        made.append(Delivery([], *args, **kw))
        if len(made) == document:
            made[-1].__dict__["Parse"] = failing(error("injected"))
        return made[-1]

    monkeypatch.setattr(artifacts.expat, "ParserCreate", parser)
    assert ENCODING in refusal(lambda: artifacts.obtain(repository, IDENTITY))
    assert len(made) == document


# -- released elements -------------------------------------------------------------


def test_processed_packages_are_released(tmp_path, monkeypatch):
    real = artifacts._xml_elements
    roots = []

    def watched(*args):
        for root, element in real(*args):
            roots[:] = [root]
            yield root, element

    monkeypatch.setattr(artifacts, "_xml_elements", watched)
    names = [f"other-{n}" for n in range(500)] + ["grafana"]
    assert entry(tmp_path, primary(*names))[0] == "Packages/grafana.rpm"
    assert roots[0].tag.endswith("}metadata")
    assert len(roots[0]) == 0
