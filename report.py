from datetime import datetime
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

SEV = {"Critical": "#b00020", "High": "#e65100", "Medium": "#f9a825", "Low": "#546e7a"}

def build_pdf(path, alerts, stats):
    s = getSampleStyleSheet()
    doc = SimpleDocTemplate(path, pagesize=A4, title="Security Incident Report")
    st = [Paragraph("Security Incident Report", s["Title"]),
          Paragraph(f"Generated {datetime.now():%Y-%m-%d %H:%M}", s["Normal"]), Spacer(1, 12),
          Paragraph("Summary", s["Heading2"]),
          Paragraph(f"Events analysed: {stats['events']} | Alerts: {len(alerts)} | "
                    f"Critical: {stats['sev'].get('Critical',0)} | High: {stats['sev'].get('High',0)} | "
                    f"Medium: {stats['sev'].get('Medium',0)} | Low: {stats['sev'].get('Low',0)}", s["Normal"]),
          Spacer(1, 12), Paragraph("Alerts", s["Heading2"])]
    rows = [["Severity", "Rule", "IP", "Target", "Count", "First seen", "Sources"]]
    for a in alerts:
        rows.append([a["severity"], Paragraph(a["rule"], s["BodyText"]), Paragraph(a["ip"], s["BodyText"]),
                     Paragraph(str(a["user"]), s["BodyText"]), a["count"], a["first"][11:19], a["sources"]])
    t = Table(rows, repeatRows=1, colWidths=[55, 95, 90, 75, 35, 55, 70])
    style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263238")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
             ("GRID", (0, 0), (-1, -1), .25, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]
    for i, a in enumerate(alerts, 1):
        style.append(("TEXTCOLOR", (0, i), (0, i), colors.HexColor(SEV[a["severity"]])))
    t.setStyle(TableStyle(style))
    st += [t, Spacer(1, 12), Paragraph("Recommended actions", s["Heading2"]),
           Paragraph("Block offending IPs at the firewall, enforce account lockout and MFA, disable password "
                     "authentication for SSH (use keys), reset credentials of any account in a 'Possible compromise' alert, "
                     "and review logs of every source listed in correlated alerts.", s["Normal"])]
    doc.build(st)
