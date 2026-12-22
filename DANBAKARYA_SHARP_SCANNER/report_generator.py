from __future__ import annotations

import html
import os
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Image,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
)

from logger import REPORTS_DIR

LOGO_PATH = Path(__file__).resolve().parent / "assets" / "danbakarya-logo.jpeg"


def _paragraph_text(value: object) -> str:
    return html.escape(str(value)).replace("\n", "<br/>")


def _draw_page(
    canvas, document, company_name: str, developer_name: str
) -> None:
    canvas.saveState()
    width, height = A4
    canvas.setStrokeColor(colors.HexColor("#1266D6"))
    canvas.setLineWidth(0.7)
    canvas.line(18 * mm, height - 19 * mm, width - 18 * mm, height - 19 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#53657A"))
    canvas.drawString(18 * mm, 12 * mm, f"{company_name} | {developer_name}")
    canvas.drawRightString(width - 18 * mm, 12 * mm, f"Page {document.page}")
    canvas.restoreState()


def generate_pdf_report(
    title: str,
    sections: Iterable[tuple[str, Iterable[object]]],
    destination: str | Path | None = None,
    *,
    company_name: str = "DANBAKARYA SHARP SCANNER",
    developer_name: str = "DANBAKARYA PHONE REPAIR",
    slogan: str = "",
    reference: str | None = None,
) -> Path:
    reports_dir = Path(os.environ.get("DSS_REPORT_DIR", REPORTS_DIR))
    reports_dir.mkdir(parents=True, exist_ok=True)
    if destination is None:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = reports_dir / f"report_{stamp}.pdf"
    else:
        target = Path(destination).expanduser().resolve()
        if target.suffix.lower() != ".pdf":
            raise ValueError("Report destination must use a .pdf extension.")
        target.parent.mkdir(parents=True, exist_ok=True)

    document = SimpleDocTemplate(
        str(target),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=26 * mm,
        bottomMargin=20 * mm,
        title=title,
        author=developer_name,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ScannerTitle",
        parent=styles["Title"],
        textColor=colors.HexColor("#0B2B66"),
        alignment=TA_LEFT,
        spaceAfter=8,
    )
    section_style = ParagraphStyle(
        "ScannerSection",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#1266D6"),
        spaceBefore=12,
        spaceAfter=5,
    )
    body_style = ParagraphStyle(
        "ScannerBody",
        parent=styles["BodyText"],
        leading=14,
        spaceAfter=4,
    )
    story = []
    if LOGO_PATH.is_file():
        logo = Image(str(LOGO_PATH), width=34 * mm, height=34 * mm)
        story.extend([logo, Spacer(1, 4)])
    story.extend(
        [
            Paragraph(_paragraph_text(title), title_style),
            Paragraph(
                f"Generated: {_paragraph_text(datetime.now().astimezone().isoformat(timespec='seconds'))}",
                body_style,
            ),
            Paragraph(f"Company: {_paragraph_text(company_name)}", body_style),
            Paragraph(f"Developer: {_paragraph_text(developer_name)}", body_style),
            *(
                [Paragraph(f"Slogan: {_paragraph_text(slogan)}", body_style)]
                if slogan
                else []
            ),
            Spacer(1, 8),
        ]
    )
    if reference:
        story.append(
            Paragraph(f"Report reference: {_paragraph_text(reference)}", body_style)
        )
    for section_title, values in sections:
        story.append(Paragraph(_paragraph_text(section_title), section_style))
        lines = list(values)
        if not lines:
            lines = ["Not Available"]
        story.extend(Paragraph(_paragraph_text(value), body_style) for value in lines)
    footer = lambda canvas, doc: _draw_page(
        canvas, doc, company_name, developer_name
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    return target


def export_activity_report(
    scans: list[dict[str, object]],
    events: list[dict[str, object]],
    destination: str | Path | None = None,
    repairs: list[dict[str, object]] | None = None,
) -> Path:
    scan_lines = [
        f"#{item['id']} | {item['started_at']} | {item['scan_type']} | "
        f"{item['status']} | {item['summary']}"
        for item in scans
    ]
    event_lines = [
        f"{item['created_at']} | {item['severity']} | {item['event_type']} | "
        f"{item['details']}"
        for item in events
    ]
    repair_lines = [
        f"{item['created_at']} | {item['operation']} | {item['status']} | "
        f"{item['details']}"
        for item in repairs or []
    ]
    return generate_pdf_report(
        "Recent Activity Report",
        [
            ("Scan requests", scan_lines),
            ("Security events", event_lines),
            ("Repair and diagnostic operations", repair_lines),
        ],
        destination,
    )
