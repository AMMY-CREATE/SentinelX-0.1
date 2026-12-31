import io
import hashlib
import json
import struct
import zipfile

import pytest
from PIL import Image

from malware_analyzer import app as app_module
from malware_analyzer.analyze import ANALYSIS_VERSION, analyze_file, calculate_risk
from malware_analyzer.entropy import file_entropy, shannon_entropy


def _make_pe():
    data = bytearray(0x80 + 4 + 20 + 0xE0)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 0, 0, 0, 0, 0xE0, 0x0102)
    optional = 0x84 + 20
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional + 28, 0x400000)
    struct.pack_into("<I", data, optional + 32, 0x1000)
    struct.pack_into("<I", data, optional + 36, 0x200)
    struct.pack_into("<I", data, optional + 56, 0x1000)
    struct.pack_into("<I", data, optional + 60, 0x200)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<I", data, optional + 92, 16)
    return bytes(data)


def _make_elf():
    ident = b"\x7fELF" + bytes([2, 1, 1, 0, 0]) + bytes(7)
    header = struct.pack(
        "<16sHHIQQQIHHHHHH",
        ident, 2, 62, 1, 0x400000, 0, 0, 0, 64, 56, 0, 64, 0, 0,
    )
    return header


def _make_office_document():
    document = io.BytesIO()
    with zipfile.ZipFile(document, "w") as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<document/>")
    return document.getvalue()


def _make_image():
    image = io.BytesIO()
    Image.new("RGB", (3, 2), color="white").save(image, format="PNG")
    return image.getvalue()


@pytest.mark.parametrize(
    ("filename", "content", "expected_type"),
    [
        ("sample.exe", _make_pe(), "pe"),
        ("sample.elf", _make_elf(), "elf"),
        ("sample.docx", _make_office_document(), "office"),
        ("sample.png", _make_image(), "image"),
    ],
    ids=["pe", "elf", "office", "image"],
)
def test_supported_files_upload_and_render_report(
    tmp_path, monkeypatch, filename, content, expected_type
):
    reports_folder = tmp_path / "reports"
    reports_folder.mkdir()
    monkeypatch.setattr(app_module, "REPORTS_FOLDER", str(reports_folder))
    upload_folder = tmp_path / "uploads"
    upload_folder.mkdir()
    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    monkeypatch.setitem(app_module.app.config, "UPLOAD_FOLDER", str(upload_folder))

    response = app_module.app.test_client().post(
        "/analyze",
        data={"file": (io.BytesIO(content), filename)},
        content_type="multipart/form-data",
    )

    assert response.status_code == 200
    assert b"Unsupported File Type" not in response.data
    report_sections = {
        "pe": b"PE Metadata",
        "elf": b"ELF Metadata",
        "office": b"Office Document Analysis",
        "image": b"Image Analysis",
    }
    assert report_sections[expected_type] in response.data
    reports = list(reports_folder.glob("*.json"))
    assert len(reports) == 1
    report = json.loads(reports[0].read_text(encoding="utf-8"))
    assert report["type"] == expected_type
    assert list(upload_folder.iterdir()) == []
    if expected_type == "pe":
        assert report["pe"]["is_pe"]
    elif expected_type == "elf":
        assert report["elf"]["is_elf"]
    elif expected_type == "office":
        assert isinstance(report["doc_analysis"]["macros"], dict)
        assert "macro_analysis_error" not in report["doc_analysis"]
    else:
        assert report["image_info"]["is_image"]
        assert (report["image_info"]["width"], report["image_info"]["height"]) == (3, 2)
        assert report["entropy"] == pytest.approx(0.0)
        assert report["entropy_unit"] == "bits/channel"
        assert report["file_entropy"] > report["entropy"]
        assert report["risk"]["score"] == 0
        assert b"not used for risk scoring" in response.data
        assert b"bits/channel" in response.data


def test_file_entropy_uses_bounded_streaming_reads(tmp_path):
    content = bytes(range(256)) * 20
    path = tmp_path / "entropy.bin"
    path.write_bytes(content)

    assert file_entropy(path, chunk_size=73) == pytest.approx(shannon_entropy(content))
    assert file_entropy(path, sample_size=256, chunk_size=73) == pytest.approx(8.0)


def test_image_entropy_uses_decoded_pixels_and_is_not_a_risk_signal(tmp_path):
    image_data = bytes(range(256)) * 768
    path = tmp_path / "noisy.png"
    Image.frombytes("RGB", (256, 256), image_data).save(path, format="PNG")

    report = analyze_file(str(path))

    assert report["entropy"] == pytest.approx(8.0)
    assert report["entropy_source"] == "decoded image pixel channels"
    assert report["entropy_unit"] == "bits/channel"
    assert report["risk"]["score"] == 0
    assert not any("entropy" in reason.lower() for reason in report["risk"]["reasons"])


def test_upload_reanalyzes_reports_from_an_older_analysis_version(tmp_path, monkeypatch):
    reports_folder = tmp_path / "reports"
    reports_folder.mkdir()
    monkeypatch.setattr(app_module, "REPORTS_FOLDER", str(reports_folder))
    upload_folder = tmp_path / "uploads"
    upload_folder.mkdir()
    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    monkeypatch.setitem(app_module.app.config, "UPLOAD_FOLDER", str(upload_folder))

    content = _make_image()
    file_hash = hashlib.sha256(content).hexdigest()
    stale_report = {
        "file": "sample.png",
        "hashes": {"sha256": file_hash},
        "entropy": 7.932,
    }
    (reports_folder / f"{file_hash}.json").write_text(
        json.dumps(stale_report),
        encoding="utf-8",
    )

    response = app_module.app.test_client().post(
        "/analyze",
        data={"file": (io.BytesIO(content), "sample.png")},
        content_type="multipart/form-data",
    )

    refreshed_report = json.loads((reports_folder / f"{file_hash}.json").read_text(encoding="utf-8"))
    assert response.status_code == 200
    assert b"Image pixel entropy:" in response.data
    assert refreshed_report["analysis_version"] == ANALYSIS_VERSION
    assert refreshed_report["entropy"] == pytest.approx(0.0)
    assert list(upload_folder.iterdir()) == []


def test_health_endpoint_returns_ready_status():
    response = app_module.app.test_client().get("/healthz")

    assert response.status_code == 200
    assert response.json == {"status": "ok"}


def test_report_route_rejects_non_sha256_identifiers():
    response = app_module.app.test_client().get("/view_report/not-a-hash")

    assert response.status_code == 404


@pytest.mark.parametrize("temp_filename", ["../README.md", r"..\README.md", r"D:\SentinelX\backend\README.md"])
def test_rescan_rejects_paths_outside_upload_folder(temp_filename):
    response = app_module.app.test_client().post(
        "/rescan",
        data={"temp_filename": temp_filename, "original_filename": "sample.png"},
    )

    assert response.status_code == 400


@pytest.mark.parametrize("file_type", ["apk", "office", "image"])
def test_container_entropy_does_not_increase_risk(file_type):
    risk = calculate_risk({
        "type": file_type,
        "entropy": 7.932,
        "entropy_for_risk": None,
    })

    assert risk["score"] == 0
    assert not any("entropy" in reason.lower() for reason in risk["reasons"])


def test_executable_section_entropy_contributes_to_risk():
    risk = calculate_risk({
        "type": "pe",
        "entropy_for_risk": 7.5,
    })

    assert risk["score"] == 20
    assert any("executable-section entropy" in reason.lower() for reason in risk["reasons"])
