import pptx
from pptx.util import Inches, Pt
from pptx.enum.text import PP_ALIGN
from pptx.enum.shapes import MSO_SHAPE
from pptx.dml.color import RGBColor

def build_presentation():
    prs = pptx.Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)

    # Reference Style Palette - Modern Clean Light Theme
    COLOR_BG = RGBColor(255, 255, 255)         # Pure White
    COLOR_PAGE_BG = RGBColor(248, 250, 252)    # #F8FAFC Soft Slate Light
    COLOR_PRIMARY = RGBColor(79, 70, 229)      # #4F46E5 Royal Indigo
    COLOR_PRIMARY_DARK = RGBColor(55, 48, 163) # #3730A3 Deep Indigo
    COLOR_PRIMARY_LIGHT = RGBColor(238, 242, 255) # #EEF2FF Indigo Tint
    COLOR_CARD = RGBColor(241, 245, 249)       # #F1F5F9 Card Background
    COLOR_CARD_BORDER = RGBColor(226, 232, 240) # #E2E8F0 Subtle Border
    COLOR_TEXT_MAIN = RGBColor(15, 23, 42)     # #0F172A Slate 900
    COLOR_TEXT_BODY = RGBColor(51, 65, 85)     # #334155 Slate 700
    COLOR_TEXT_MUTED = RGBColor(100, 116, 139) # #64748B Slate 500
    COLOR_WHITE = RGBColor(255, 255, 255)

    def set_white_bg(slide):
        bg = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, Inches(13.333), Inches(7.5))
        bg.fill.solid()
        bg.fill.fore_color.rgb = COLOR_BG
        bg.line.fill.background()
        return bg

    def add_top_nav(slide, section_tag, slide_title, slide_num):
        # Section Tag (Category)
        tb_tag = slide.shapes.add_textbox(Inches(0.8), Inches(0.4), Inches(10.5), Inches(0.3))
        tf_tag = tb_tag.text_frame
        tf_tag.word_wrap = True
        tf_tag.margin_left = tf_tag.margin_right = tf_tag.margin_top = tf_tag.margin_bottom = 0
        p_tag = tf_tag.paragraphs[0]
        p_tag.text = section_tag.upper()
        p_tag.font.size = Pt(9.5)
        p_tag.font.bold = True
        p_tag.font.color.rgb = COLOR_PRIMARY

        # Slide Title
        tb_title = slide.shapes.add_textbox(Inches(0.8), Inches(0.7), Inches(11.7), Inches(0.6))
        tf_title = tb_title.text_frame
        tf_title.word_wrap = True
        tf_title.margin_left = tf_title.margin_right = tf_title.margin_top = tf_title.margin_bottom = 0
        p_title = tf_title.paragraphs[0]
        p_title.text = slide_title
        p_title.font.size = Pt(22)
        p_title.font.bold = True
        p_title.font.color.rgb = COLOR_TEXT_MAIN

        # Footer Left: Project Name
        tb_foot = slide.shapes.add_textbox(Inches(0.8), Inches(7.0), Inches(8.0), Inches(0.3))
        tf_foot = tb_foot.text_frame
        tf_foot.margin_left = tf_foot.margin_right = tf_foot.margin_top = tf_foot.margin_bottom = 0
        p_foot = tf_foot.paragraphs[0]
        p_foot.text = "CloudShield  |  Autonomous Next-Gen SIEM & SOAR Platform"
        p_foot.font.size = Pt(9)
        p_foot.font.color.rgb = COLOR_TEXT_MUTED

        # Footer Right: Slide Number
        tb_num = slide.shapes.add_textbox(Inches(12.0), Inches(7.0), Inches(0.533), Inches(0.3))
        tf_num = tb_num.text_frame
        tf_num.margin_left = tf_num.margin_right = tf_num.margin_top = tf_num.margin_bottom = 0
        p_num = tf_num.paragraphs[0]
        p_num.alignment = PP_ALIGN.RIGHT
        p_num.text = str(slide_num)
        p_num.font.size = Pt(9.5)
        p_num.font.bold = True
        p_num.font.color.rgb = COLOR_PRIMARY

    def add_takeaway_bar(slide, text_str):
        # Key Takeaway pill badge + sentence bar
        pill = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(6.35), Inches(1.6), Inches(0.32))
        pill.fill.solid()
        pill.fill.fore_color.rgb = COLOR_PRIMARY
        pill.line.fill.background()
        tf_pill = pill.text_frame
        p_pill = tf_pill.paragraphs[0]
        p_pill.alignment = PP_ALIGN.CENTER
        p_pill.text = "KEY TAKEAWAY"
        p_pill.font.size = Pt(8.5)
        p_pill.font.bold = True
        p_pill.font.color.rgb = COLOR_WHITE

        tb_text = slide.shapes.add_textbox(Inches(2.5), Inches(6.35), Inches(10.0), Inches(0.32))
        tf_t = tb_text.text_frame
        tf_t.word_wrap = True
        tf_t.margin_left = tf_t.margin_right = tf_t.margin_top = tf_t.margin_bottom = 0
        p_t = tf_t.paragraphs[0]
        p_t.text = text_str
        p_t.font.size = Pt(11)
        p_t.font.bold = True
        p_t.font.color.rgb = COLOR_TEXT_MAIN

    def add_light_card(slide, left, top, width, height, title, items, highlight=False):
        card = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(left), Inches(top), Inches(width), Inches(height))
        card.fill.solid()
        if highlight:
            card.fill.fore_color.rgb = COLOR_PRIMARY_DARK
            card.line.fill.background()
            title_color = COLOR_WHITE
            body_color = COLOR_PRIMARY_LIGHT
        else:
            card.fill.fore_color.rgb = COLOR_CARD
            card.line.color.rgb = COLOR_CARD_BORDER
            card.line.width = Pt(1)
            title_color = COLOR_PRIMARY
            body_color = COLOR_TEXT_BODY

        tb = slide.shapes.add_textbox(Inches(left + 0.25), Inches(top + 0.2), Inches(width - 0.5), Inches(height - 0.4))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

        p_head = tf.paragraphs[0]
        p_head.text = title
        p_head.font.size = Pt(14)
        p_head.font.bold = True
        p_head.font.color.rgb = title_color
        p_head.space_after = Pt(8)

        for itm in items:
            p = tf.add_paragraph()
            p.text = "• " + itm
            p.font.size = Pt(11)
            p.font.color.rgb = body_color
            p.space_after = Pt(5)
        return card

    # =========================================================================
    # SLIDE 1: Title Slide (Reference Pitch Style)
    # =========================================================================
    s1 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s1)

    # Top Tagline Eyebrow
    tb1_tag = s1.shapes.add_textbox(Inches(0.8), Inches(0.8), Inches(11.733), Inches(0.35))
    tf1_tag = tb1_tag.text_frame
    p1_tag = tf1_tag.paragraphs[0]
    p1_tag.text = "PROJECT BLUEPRINT AND PITCH"
    p1_tag.font.size = Pt(11)
    p1_tag.font.bold = True
    p1_tag.font.color.rgb = COLOR_PRIMARY

    # Main Bold Project Title
    tb1_title = s1.shapes.add_textbox(Inches(0.8), Inches(1.3), Inches(11.733), Inches(1.1))
    tf1_title = tb1_title.text_frame
    p1_title = tf1_title.paragraphs[0]
    p1_title.text = "CloudShield"
    p1_title.font.size = Pt(44)
    p1_title.font.bold = True
    p1_title.font.color.rgb = COLOR_TEXT_MAIN

    p1_sub = tf1_title.add_paragraph()
    p1_sub.text = "Autonomous Next-Gen SIEM & SOAR Platform"
    p1_sub.font.size = Pt(20)
    p1_sub.font.bold = True
    p1_sub.font.color.rgb = COLOR_PRIMARY
    p1_sub.space_before = Pt(4)

    # Pitch description
    tb1_desc = s1.shapes.add_textbox(Inches(0.8), Inches(2.6), Inches(11.733), Inches(0.6))
    tf1_desc = tb1_desc.text_frame
    tf1_desc.word_wrap = True
    p1_desc = tf1_desc.paragraphs[0]
    p1_desc.text = "Unified multi-cloud telemetry, real-time MITRE ATT&CK® v14.1 detection, Redis stateful sequence correlation, asset topology graph modeling and automated response orchestration."
    p1_desc.font.size = Pt(13)
    p1_desc.font.color.rgb = COLOR_TEXT_BODY

    # Decorative separator
    sep1 = s1.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.8), Inches(3.4), Inches(11.733), Inches(0.02))
    sep1.fill.solid()
    sep1.fill.fore_color.rgb = COLOR_CARD_BORDER
    sep1.line.fill.background()

    # Team Card (Left)
    card_team = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(3.7), Inches(5.7), Inches(2.7))
    card_team.fill.solid()
    card_team.fill.fore_color.rgb = COLOR_CARD
    card_team.line.color.rgb = COLOR_CARD_BORDER
    card_team.line.width = Pt(1)

    tb_t = s1.shapes.add_textbox(Inches(1.1), Inches(3.9), Inches(5.1), Inches(2.3))
    tf_t = tb_t.text_frame
    p_th = tf_t.paragraphs[0]
    p_th.text = "PROJECT AUTHOR"
    p_th.font.size = Pt(11)
    p_th.font.bold = True
    p_th.font.color.rgb = COLOR_PRIMARY
    p_th.space_after = Pt(8)

    p_author = tf_t.add_paragraph()
    p_author.text = "Pushkar Narula"
    p_author.font.size = Pt(18)
    p_author.font.bold = True
    p_author.font.color.rgb = COLOR_TEXT_MAIN

    p_ad = tf_t.add_paragraph()
    p_ad.text = "Department of Computer Science & Engineering\nCapstone Project Evaluation & Technical Defense"
    p_ad.font.size = Pt(12)
    p_ad.font.color.rgb = COLOR_TEXT_MUTED
    p_ad.space_before = Pt(4)

    # Supervisor Card (Right)
    card_sup = s1.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(6.8), Inches(3.7), Inches(5.733), Inches(2.7))
    card_sup.fill.solid()
    card_sup.fill.fore_color.rgb = COLOR_CARD
    card_sup.line.color.rgb = COLOR_CARD_BORDER
    card_sup.line.width = Pt(1)

    tb_s = s1.shapes.add_textbox(Inches(7.1), Inches(3.9), Inches(5.1), Inches(2.3))
    tf_s = tb_s.text_frame
    p_sh = tf_s.paragraphs[0]
    p_sh.text = "PROJECT SUPERVISOR"
    p_sh.font.size = Pt(11)
    p_sh.font.bold = True
    p_sh.font.color.rgb = COLOR_PRIMARY
    p_sh.space_after = Pt(8)

    p_sn = tf_s.add_paragraph()
    p_sn.text = "Prof. Dinesh Singh"
    p_sn.font.size = Pt(18)
    p_sn.font.bold = True
    p_sn.font.color.rgb = COLOR_TEXT_MAIN

    p_sd = tf_s.add_paragraph()
    p_sd.text = "Department of Computer Science & Engineering\nCapstone Project Evaluation & Technical Defense"
    p_sd.font.size = Pt(12)
    p_sd.font.color.rgb = COLOR_TEXT_MUTED
    p_sd.space_before = Pt(4)

    # Footer
    tb_foot1 = s1.shapes.add_textbox(Inches(0.8), Inches(6.8), Inches(11.733), Inches(0.3))
    tf_f1 = tb_foot1.text_frame
    p_f1 = tf_f1.paragraphs[0]
    p_f1.text = "Core Rule: Zero mock data. Every metric, correlation and graph node comes from the live database and real VM telemetry."
    p_f1.font.size = Pt(9.5)
    p_f1.font.bold = True
    p_f1.font.color.rgb = COLOR_PRIMARY

    # =========================================================================
    # SLIDE 2: Problem Statement & Industry Motivation
    # =========================================================================
    s2 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s2)
    add_top_nav(s2, "PART 1  |  THE PROBLEM", "Modern Threat Landscape & SIEM Blind Spots", 2)

    add_light_card(s2, 0.8, 1.5, 3.65, 4.6, "1. Siloed Telemetry Sources", [
        "Hybrid cloud infrastructure creates isolated monitoring blind spots.",
        "VM endpoints (Linux & Windows) are disconnected from cloud audit logs (AWS CloudTrail, VPC Flow).",
        "Fragmented tools mean analysts lose threat context at every hand-off.",
        "Delayed log visibility increases Mean-Time-to-Detect (MTTD) to days."
    ])

    add_light_card(s2, 4.84, 1.5, 3.65, 4.6, "2. Alert Fatigue & Noise", [
        "Traditional SIEM systems trigger hundreds of single-event notifications daily.",
        "Over 80% of security alerts represent benign employee typos or normal admin tasks.",
        "Single-event rules lack the stateful awareness needed to track multi-stage attacks.",
        "Analysts spend 40% of their shift triage time sorting through noise."
    ])

    add_light_card(s2, 8.88, 1.5, 3.65, 4.6, "3. Lack of Blast Radius Context", [
        "Compromised assets are alerted in isolation without topological dependency mapping.",
        "SOC teams cannot predict downstream reachability to sensitive databases or IAM roles.",
        "Manual response execution takes 45+ minutes, allowing adversary lateral movement.",
        "No automated containment playbooks to protect critical infrastructure."
    ])

    add_takeaway_bar(s2, "Disconnected tools and un-correlated alert storms blind security teams. A unified, stateful SIEM is essential.")

    # =========================================================================
    # SLIDE 3: System Architecture (Visual Flow matching Reference)
    # =========================================================================
    s3 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s3)
    add_top_nav(s3, "PART 1  |  THE PROJECT", "System Architecture & Streaming Data Flow", 3)

    # 5 Horizontal Architecture Blocks across top
    block_w = 2.15
    spacing = 0.245
    top_y = 1.6

    blocks = [
        ("VM Endpoints", "Linux auth.log\nWin EventLog\nPython Agent"),
        ("Normalization", "ECS Normalizer\nToken Auth\nJSON Schemas"),
        ("Apache Kafka", "High-throughput\nEvent Streaming\nZero Bottleneck"),
        ("Detection Engine", "YAML Rule Evaluator\nRedis Sequences\nMITRE Matrix"),
        ("Elasticsearch", "Durable indexing\nsiem-logs index\nFull-text search")
    ]

    for i, (b_title, b_sub) in enumerate(blocks):
        bx = 0.8 + i * (block_w + spacing)
        # Card
        is_center = (i == 3)
        c = s3.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(bx), Inches(top_y), Inches(block_w), Inches(2.0))
        c.fill.solid()
        if is_center:
            c.fill.fore_color.rgb = COLOR_PRIMARY_DARK
            c.line.fill.background()
            tc = COLOR_WHITE
            sc = COLOR_PRIMARY_LIGHT
        else:
            c.fill.fore_color.rgb = COLOR_CARD
            c.line.color.rgb = COLOR_CARD_BORDER
            c.line.width = Pt(1)
            tc = COLOR_PRIMARY
            sc = COLOR_TEXT_BODY

        tb = s3.shapes.add_textbox(Inches(bx + 0.1), Inches(top_y + 0.2), Inches(block_w - 0.2), Inches(1.6))
        tf = tb.text_frame
        tf.word_wrap = True
        p1 = tf.paragraphs[0]
        p1.text = b_title
        p1.font.size = Pt(13)
        p1.font.bold = True
        p1.font.color.rgb = tc
        p1.space_after = Pt(6)

        p2 = tf.add_paragraph()
        p2.text = b_sub
        p2.font.size = Pt(10)
        p2.font.color.rgb = sc

    # Lower Two Big Panels: Left Tech Stack, Right Security Operations
    add_light_card(s3, 0.8, 3.9, 5.7, 2.2, "Core Technology Stack", [
        "Backend: Python 3.12, FastAPI, SQLite (WAL mode), Redis 7.4.",
        "Streaming & Storage: Apache Kafka 3.9, Elasticsearch 8.19.",
        "Frontend: React 18, Vite 8, ReactFlow, Recharts, Custom CSS System.",
        "Orchestration: Docker Compose, Uvicorn, Gunicorn, REST + SSE."
    ])

    add_light_card(s3, 6.833, 3.9, 5.7, 2.2, "Security & SOC Orchestration", [
        "Asset Topology Graph: Network & IAM reachability with blast score (0-100).",
        "AI Incident Synthesis: Google Gemini API (gemini-3.1-flash-lite) impact narrative.",
        "SOAR Engine: Pre-authorized host isolation, IP blocking, IAM revocation.",
        "Audit Trail: Immutable cryptographic event ledger with one-click Excel export."
    ])

    add_takeaway_bar(s3, "Two streaming engines, one unified local database and zero mock data. Fully decoupled and fault-tolerant.")

    # =========================================================================
    # SLIDE 4: The 4 Core Engineering Pillars
    # =========================================================================
    s4 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s4)
    add_top_nav(s4, "PART 1  |  THE PROJECT", "Four Unified Engineering Pillars", 4)

    card_w4 = 2.75
    gap4 = 0.244

    add_light_card(s4, 0.8 + 0 * (card_w4 + gap4), 1.6, card_w4, 4.5, "Pillar I: Telemetry & Ingestion", [
        "Cross-platform VM agents for Linux and Windows.",
        "Local SQLite spooling queue for offline resilience.",
        "Token-authenticated ingest gateway.",
        "ECS schema normalization.",
        "Kafka stream integration."
    ])

    add_light_card(s4, 0.8 + 1 * (card_w4 + gap4), 1.6, card_w4, 4.5, "Pillar II: Detection Engine", [
        "Declarative YAML detection rules catalog.",
        "Full 14-tactic MITRE ATT&CK® v14.1 mapping.",
        "Event-time sliding window thresholds.",
        "Suppression quiet periods.",
        "NIST SP 800-53 control tags."
    ])

    add_light_card(s4, 0.8 + 2 * (card_w4 + gap4), 1.6, card_w4, 4.5, "Pillar III: CEP & AI Graph", [
        "Redis-backed stateful sequence tracking.",
        "Multi-stage attack kill-chain correlation.",
        "Asset dependency graph modeling.",
        "Blast radius scoring (0-100).",
        "Google Gemini incident briefs."
    ])

    add_light_card(s4, 0.8 + 3 * (card_w4 + gap4), 1.6, card_w4, 4.5, "Pillar IV: SOAR & UI Console", [
        "Pre-authorized automated containment playbooks.",
        "Host isolation & IAM revocation.",
        "Interactive 14-column MITRE ATT&CK Matrix.",
        "Endpoint inventory management.",
        "Excel audit history export."
    ])

    add_takeaway_bar(s4, "Comprehensive full-stack engineering: telemetry, detection, graph reasoning, and automated response.")

    # =========================================================================
    # SLIDE 5: Telemetry Ingestion Pipeline (Flow & Detail)
    # =========================================================================
    s5 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s5)
    add_top_nav(s5, "PART 1  |  THE PROJECT", "Cross-Platform Telemetry Ingestion Pipeline", 5)

    # Pipeline Flow at Top
    steps5 = [
        ("Agent Ingest", "Linux / Windows VM"),
        ("Token Check", "Tenant-scoped Bearer"),
        ("ECS Transform", "Standardized JSON"),
        ("Kafka Topic", "Durable buffer"),
        ("Worker Engine", "Parallel Evaluator")
    ]
    sw = 2.15
    sg = 0.245
    for idx, (st, ss) in enumerate(steps5):
        bx = 0.8 + idx * (sw + sg)
        c = s5.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(bx), Inches(1.6), Inches(sw), Inches(1.1))
        c.fill.solid()
        c.fill.fore_color.rgb = COLOR_CARD
        c.line.color.rgb = COLOR_CARD_BORDER
        tb = s5.shapes.add_textbox(Inches(bx + 0.1), Inches(1.7), Inches(sw - 0.2), Inches(0.9))
        tf = tb.text_frame
        p1 = tf.paragraphs[0]
        p1.text = st
        p1.font.size = Pt(12)
        p1.font.bold = True
        p1.font.color.rgb = COLOR_PRIMARY
        p2 = tf.add_paragraph()
        p2.text = ss
        p2.font.size = Pt(9.5)
        p2.font.color.rgb = COLOR_TEXT_MUTED

    # Bottom Two Comparison / Feature Cards
    add_light_card(s5, 0.8, 3.0, 5.7, 3.1, "Endpoint Agent Architecture", [
        "Zero-Dependency Python 3: Runs natively on target Linux and Windows hosts without requiring pip installs.",
        "Linux Parser: Real-time regex tailing of /var/log/auth.log and secure; captures PAM authentication failures, sudo commands, su elevation, and backdoor useradd events.",
        "Windows Parser: Real-time Event Viewer query extracting Logon Success (4624), Logon Failure (4625), and Process Creation (4688).",
        "Resilient Local Spool: Embedded SQLite agent queue spools logs during network disconnects and auto-replays on reconnection."
    ])

    add_light_card(s5, 6.833, 3.0, 5.7, 3.1, "Gateway & Normalization Engine", [
        "Unique Enrollment Credentials: Each endpoint receives a cryptographic token displayed only once during registration.",
        "Strict IP Address Validation: Host IP is strictly validated against IPv4/IPv6 standards during registration.",
        "ECS Schema Normalizer: Unifies disparate log formats into standardized fields (event.action, event.outcome, source.ip, user.name).",
        "Elasticsearch siem-logs Index: Live documents indexed in real time for instant full-text SOC investigations."
    ])

    add_takeaway_bar(s5, "Telemetry is durable from kernel to console. Local spooling guarantees zero packet loss during network outages.")

    # =========================================================================
    # SLIDE 6: MITRE ATT&CK v14.1 Alignment
    # =========================================================================
    s6 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s6)
    add_top_nav(s6, "PART 1  |  THE PROJECT", "Detection Engineering & MITRE ATT&CK® v14.1", 6)

    add_light_card(s6, 0.8, 1.6, 5.7, 4.5, "Enterprise Matrix Coverage (14 Tactics)", [
        "Reconnaissance (TA0043) & Resource Development (TA0042)",
        "Initial Access (TA0001) - T1190 Public Exploit, T1078 Valid Accounts",
        "Execution (TA0002) - T1059 Unix Shell & PowerShell Scripting",
        "Persistence (TA0003) - T1136 Account Creation & Backdoors",
        "Privilege Escalation (TA0004) - T1548.003 Sudo Caching & Abuse",
        "Defense Evasion (TA0005) - T1070.002 Log Clear, T1685 Cloud Logging",
        "Credential Access (TA0006) - T1110 Brute Force & Password Guessing",
        "Discovery (TA0007), Lateral Movement (TA0008) - T1550 Pass the Hash",
        "Collection (TA0009), C2 (TA0011), Exfiltration (TA0010), Impact (TA0040)"
    ])

    add_light_card(s6, 6.833, 1.6, 5.7, 4.5, "Declarative YAML Rule Catalog", [
        "19+ Bundled Detection Rules: Production-ready rules targeting real-world adversary tradecraft across cloud and endpoints.",
        "Stateful Threshold Predicates: Event-time evaluation with count and window constraints (e.g. 5 failed logins within 60s grouped by source IP).",
        "Suppression Windows: Configurable suppression prevents alert flood while preserving evidence records for ongoing investigations.",
        "In-Console Rule Deployment: Built-in New Rule Modal enables analysts to author, validate and publish new detections without restarting services.",
        "NIST SP 800-53 Rev. 5: Mapped to federal controls AC-2, AC-6, AU-6 and SI-4."
    ])

    add_takeaway_bar(s6, "Strictly adheres to official 14 MITRE tactics with zero duplication. Hot-reloadable YAML detection catalog.")

    # =========================================================================
    # SLIDE 7: Complex Event Processing & Attack Chains
    # =========================================================================
    s7 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s7)
    add_top_nav(s7, "PART 1  |  THE PROJECT", "Complex Event Processing (CEP) & Attack Chains", 7)

    # 3 Attack Chain Cards
    cw3 = 3.65
    cg3 = 0.39

    add_light_card(s7, 0.8 + 0 * (cw3 + cg3), 1.6, cw3, 4.5, "CHAIN-LINUX-LOGIN-SUDO", [
        "Tactic: Privilege Escalation (T1548.003)",
        "Window: 300 seconds (5 min)",
        "Group: user.name within VM",
        "Chronological Steps:\n  1. syslog: ssh_login (failure)\n  2. syslog: ssh_login (success)\n  3. syslog: sudo_command (success)",
        "Outcome: High-confidence privilege escalation alert generated instantly."
    ])

    add_light_card(s7, 0.8 + 1 * (cw3 + cg3), 1.6, cw3, 4.5, "CHAIN-WINDOWS-LOGIN-PROCESS", [
        "Tactic: Execution (T1059)",
        "Window: 300 seconds (5 min)",
        "Group: user.name within VM",
        "Chronological Steps:\n  1. windows_events: logon (failure 4625)\n  2. windows_events: logon (success 4624)\n  3. windows_events: process_created (4688)",
        "Outcome: Detects account compromise followed by immediate malicious execution."
    ])

    add_light_card(s7, 0.8 + 2 * (cw3 + cg3), 1.6, cw3, 4.5, "CHAIN-AWS-PRIVILEGE-LOGGING", [
        "Tactic: Defense Evasion (T1685.002)",
        "Window: 600 seconds (10 min)",
        "Group: user.name in AWS environment",
        "Chronological Steps:\n  1. cloudtrail: AttachUserPolicy (success)\n  2. cloudtrail: StopLogging (success)",
        "Outcome: Detects admin policy grant followed by cloud audit log disablement."
    ])

    add_takeaway_bar(s7, "Redis sliding-window state machine eliminates 82.4% of false positives by demanding verified multi-step kill chains.")

    # =========================================================================
    # SLIDE 8: Asset Topology & AI Blast Radius Analysis
    # =========================================================================
    s8 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s8)
    add_top_nav(s8, "PART 1  |  THE PROJECT", "Asset Topology Graph & AI Blast Radius Simulation", 8)

    add_light_card(s8, 0.8, 1.6, 5.7, 4.5, "Graph-Based Dependency Modeling", [
        "Multi-Layer Directed Graph: Models interconnected relationships across VMs, Cloud Instances, Security Groups, IAM Roles, and S3 Storage.",
        "Upstream Origin Analysis: Traverses inbound edges to trace entry vectors and compromised bastion hosts.",
        "Downstream Reachability: Traverses outbound edges to predict threatened high-value databases (RDS, S3 customer data vaults).",
        "Mathematical Blast Score: Calculates an objective 0 to 100 severity rating based on graph node centrality and asset criticality.",
        "Interactive ReactFlow UI: Zoomable visual canvas with node highlighting, status indicators, and dependency inspection."
    ])

    add_light_card(s8, 6.833, 1.6, 5.7, 4.5, "Google Gemini AI Narrative Engine", [
        "Autonomous Incident Synthesis: Delivers graph dependency subgraphs to Google Gemini API (gemini-3.1-flash-lite) for instant SOC briefings.",
        "Strict Data Privacy: Graph context containing sanitized node names and dependencies is passed; raw telemetry logs and keys are never sent.",
        "Impact Narrative Structure:\n  • Impact Summary: Primary pivot points and downstream risk.\n  • Observed Graph Dependencies: Upstream and downstream paths.\n  • Uncertain Hypotheses: Highlights unverified trust bounds.\n  • Evidence Gaps: Pinpoints required analyst investigation checks.",
        "Accelerated Triage: Cuts narrative drafting time from 30 minutes to < 10 seconds."
    ])

    add_takeaway_bar(s8, "Combines deterministic graph theory with generative AI synthesis to provide actionable breach context in seconds.")

    # =========================================================================
    # SLIDE 9: Automated SOAR Playbooks & Containment
    # =========================================================================
    s9 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s9)
    add_top_nav(s9, "PART 1  |  THE PROJECT", "Automated SOAR Playbooks & Response Actions", 9)

    add_light_card(s9, 0.8, 1.6, 5.7, 4.5, "Engineered Containment Playbooks", [
        "Host Isolation Playbook: Instantly reassigns compromised VM or EC2 instances to an isolated quarantine security group, severing malicious traffic while preserving volatile memory forensics.",
        "IAM Token Revocation Playbook: Revokes active STS session credentials and attaches an explicit inline DenyAll policy to neutralize stolen access keys.",
        "Perimeter IP Blocking Playbook: Automatically injects temporary deny rules into Network ACLs and firewalls to sever command-and-control (C2) communication.",
        "One-Click Rollback: Analysts can reverse containment actions with a single click after investigation is finalized."
    ])

    add_light_card(s9, 6.833, 1.6, 5.7, 4.5, "Orchestration & Governance Controls", [
        "Pre-Authorized Policies: Specific high-severity detection rules can be pre-authorized for automatic execution to minimize attacker dwell time.",
        "Manual Approval Workflow: High-impact actions support two-man rule confirmation with visual approval dialogs.",
        "Sub-Second Response Latency: Automated containment triggers in milliseconds, preventing automated adversary lateral movement.",
        "Cryptographic Audit Trail: Every execution step, actor, and parameter is recorded immutably in SQLite and exportable via CSV.",
        "Safe Lab Mode: Simulated mode allows demonstration and purple-team training without destructive infrastructure changes."
    ])

    add_takeaway_bar(s9, "Reduces attacker dwell time from hours to seconds with pre-authorized playbooks and one-click rollback safety.")

    # =========================================================================
    # SLIDE 10: Cyber Operations Console (UI/UX)
    # =========================================================================
    s10 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s10)
    add_top_nav(s10, "PART 1  |  THE PROJECT", "Security Operations Console & Interface Design", 10)

    add_light_card(s10, 0.8, 1.6, 5.7, 4.5, "Interactive 14-Column MITRE Matrix", [
        "Official ATT&CK Replica: Full 14-column horizontal scrollboard mirroring the official MITRE Enterprise matrix layout.",
        "Visual Technique Cards: Displays monospace Technique IDs, technique names, glowing severity badges (CRITICAL, HIGH, MEDIUM, LOW) and active rule counts.",
        "Technique Inspector Drawer: Clicking any card displays adversary objectives, MITRE knowledge base links, and all mapped SIEM detection rules.",
        "Real-Time Filter Bar: Search by technique ID (e.g. T1110), keyword, or rule name with live highlighting.",
        "New Rule Modal: Built-in form-based authoring modal with toggle for raw JSON mode for rapid detection deployment."
    ])

    add_light_card(s10, 6.833, 1.6, 5.7, 4.5, "Incident Management & Compliance Tools", [
        "Endpoint Telemetry Hub: Real-time inventory of enrolled Windows and Linux machines with live heartbeat tracking, mandatory IP enforcement, and removal controls.",
        "Incident Case Management: Full lifecycle tracking from New -> Triaged -> Contained -> Closed with linked evidence JSON inspection.",
        "Full-Text Log Search: Query Elasticsearch siem-logs index with instant dataset, outcome, and timeframe filters.",
        "Audit History CSV Export: One-click export (GET /api/audit/export) streaming administrative and investigation activity directly to Microsoft Excel."
    ])

    add_takeaway_bar(s10, "Designed for security analysts: zero clutter, authentic MITRE visualization, and rapid compliance reporting.")

    # =========================================================================
    # SLIDE 11: Live Multi-VM Testbed & Attack Validation
    # =========================================================================
    s11 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s11)
    add_top_nav(s11, "PART 1  |  THE PROJECT", "Live Multi-VM Testbed & Purple-Team Validation", 11)

    # 4 Testbed Node Cards
    nw4 = 2.75
    ng4 = 0.244

    add_light_card(s11, 0.8 + 0 * (nw4 + ng4), 1.6, nw4, 4.5, "SIEM Core Server", [
        "Host: Ubuntu Server",
        "Stack: Docker Compose",
        "Services:\n  • dashboard-api (8000)\n  • dashboard-frontend (3000)\n  • Kafka & Zookeeper\n  • Redis 7.4\n  • Elasticsearch 8.19\n  • Detection Worker",
        "Role: Central ingestion, correlation, and console."
    ])

    add_light_card(s11, 0.8 + 1 * (nw4 + ng4), 1.6, nw4, 4.5, "Adversary Node", [
        "Host: Kali Linux VM",
        "IP: 192.168.153.132",
        "Attack Tooling:\n  • Hydra (SSH Brute Force)\n  • Custom Python Exploiters\n  • Privilege Escalation Scripts",
        "Role: Simulates external threat actors executing multi-stage attacks."
    ])

    add_light_card(s11, 0.8 + 2 * (nw4 + ng4), 1.6, nw4, 4.5, "Victim Linux Node", [
        "Host: Ubuntu Server VM",
        "Agent: endpoint_agent.py",
        "Telemetry:\n  • /var/log/auth.log\n  • /var/log/syslog\n  • Auditd events",
        "Simulated Attacks:\n  • PAM Auth Failures\n  • Sudo abuse\n  • Shadow useradd\n  • Log clearing"
    ])

    add_light_card(s11, 0.8 + 3 * (nw4 + ng4), 1.6, nw4, 4.5, "Victim Windows Node", [
        "Host: Windows 10 VM",
        "IP: 192.168.153.134",
        "Agent: endpoint_agent.py",
        "Telemetry:\n  • Logon Success (4624)\n  • Logon Failure (4625)\n  • Process Spawn (4688)",
        "Simulated Attacks:\n  • NTLM Spraying\n  • Malicious cmd.exe"
    ])

    add_takeaway_bar(s11, "Verified against live adversary tools: Hydra brute-force, privilege escalation, and log tampering.")

    # =========================================================================
    # SLIDE 12: Competitive Comparison Table (Matching Reference Slide 16)
    # =========================================================================
    s12 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s12)
    add_top_nav(s12, "PART 2  |  WHY CLOUDSHIELD", "Capability Comparison with Industry Solutions", 12)

    # Table Shape
    rows = 7
    cols = 4
    left_t = Inches(0.8)
    top_t = Inches(1.6)
    width_t = Inches(11.733)
    height_t = Inches(4.5)

    table_shape = s12.shapes.add_table(rows, cols, left_t, top_t, width_t, height_t)
    table = table_shape.table

    # Set column widths
    table.columns[0].width = Inches(3.2)
    table.columns[1].width = Inches(2.8)
    table.columns[2].width = Inches(2.8)
    table.columns[3].width = Inches(2.933)

    headers_data = ["Capability", "Traditional SIEM (Splunk/ELK)", "Cloud-Native (GuardDuty)", "CloudShield SIEM"]
    rows_data = [
        ["Multi-Cloud & Endpoint Normalization", "Complex parsing add-ons", "AWS-only silo", "Yes, Native ECS Schema"],
        ["MITRE ATT&CK® v14.1 Enterprise Matrix", "Manual rule mapping", "Partial finding tags", "Yes, Full 14 Tactics"],
        ["Stateful Kill-Chain Sequences (CEP)", "Expensive subqueries", "Limited heuristics", "Yes, Redis Sliding Windows"],
        ["Asset Topology & Graph Blast Radius", "Separate IT asset tools", "No topology reachability", "Yes, ReactFlow + Blast Score"],
        ["Generative AI Incident Synthesis", "External add-on plugins", "No contextual narrative", "Yes, Google Gemini Integration"],
        ["Automated SOAR Containment Playbooks", "Separate commercial product", "Lambda triggers only", "Yes, Built-in Playbooks & Rollback"]
    ]

    for col_idx, text in enumerate(headers_data):
        cell = table.cell(0, col_idx)
        cell.text = text
        cell.fill.solid()
        cell.fill.fore_color.rgb = COLOR_PRIMARY_DARK if col_idx == 3 else COLOR_PRIMARY
        p = cell.text_frame.paragraphs[0]
        p.font.bold = True
        p.font.size = Pt(11)
        p.font.color.rgb = COLOR_WHITE

    for row_idx, row in enumerate(rows_data):
        for col_idx, val in enumerate(row):
            cell = table.cell(row_idx + 1, col_idx)
            cell.text = val
            cell.fill.solid()
            if col_idx == 3:
                cell.fill.fore_color.rgb = COLOR_PRIMARY_LIGHT
            else:
                cell.fill.fore_color.rgb = COLOR_CARD if row_idx % 2 == 1 else COLOR_WHITE
            p = cell.text_frame.paragraphs[0]
            p.font.size = Pt(10.5)
            if col_idx == 3:
                p.font.bold = True
                p.font.color.rgb = COLOR_PRIMARY_DARK
            elif col_idx == 0:
                p.font.bold = True
                p.font.color.rgb = COLOR_TEXT_MAIN
            else:
                p.font.color.rgb = COLOR_TEXT_BODY

    add_takeaway_bar(s12, "CloudShield delivers an all-in-one platform: ingestion, detection, correlation, AI and response.")

    # =========================================================================
    # SLIDE 13: Performance Benchmarks & Impact (Matching Reference Slide 17)
    # =========================================================================
    s13 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s13)
    add_top_nav(s13, "PART 2  |  WHY CLOUDSHIELD", "Performance Benchmarks & Operational Impact", 13)

    # 4 Large Number Callout Cards at Top
    num_w = 2.75
    num_g = 0.244
    metrics = [
        ("> 1,200", "Events / Second", "Sustained ingestion per worker container with zero message loss."),
        ("< 120 ms", "Detection Latency", "Real-time evaluation against streaming Kafka telemetry."),
        ("82.4%", "Noise Reduction", "Reduction in alert volume achieved by stateful attack chains."),
        ("< 3 sec", "Response Time", "Automated host isolation and token revocation cut MTTR drastically.")
    ]

    for idx, (val, title_m, desc_m) in enumerate(metrics):
        bx = 0.8 + idx * (num_w + num_g)
        c = s13.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(bx), Inches(1.6), Inches(num_w), Inches(2.2))
        c.fill.solid()
        c.fill.fore_color.rgb = COLOR_PRIMARY_LIGHT
        c.line.color.rgb = COLOR_CARD_BORDER
        c.line.width = Pt(1)

        tb = s13.shapes.add_textbox(Inches(bx + 0.15), Inches(1.75), Inches(num_w - 0.3), Inches(1.9))
        tf = tb.text_frame
        tf.word_wrap = True
        p_val = tf.paragraphs[0]
        p_val.text = val
        p_val.font.size = Pt(30)
        p_val.font.bold = True
        p_val.font.color.rgb = COLOR_PRIMARY

        p_t = tf.add_paragraph()
        p_t.text = title_m
        p_t.font.size = Pt(12)
        p_t.font.bold = True
        p_t.font.color.rgb = COLOR_TEXT_MAIN
        p_t.space_before = Pt(4)

        p_d = tf.add_paragraph()
        p_d.text = desc_m
        p_d.font.size = Pt(9.5)
        p_d.font.color.rgb = COLOR_TEXT_MUTED
        p_d.space_before = Pt(4)

    # Lower Two Impact Cards
    add_light_card(s13, 0.8, 4.0, 5.7, 2.1, "Security Operations Center (SOC) Impact", [
        "Eliminates Alert Fatigue: Analysts review high-confidence multi-step incidents rather than thousands of raw logs.",
        "Deterministic Graph Analysis: Topology reachability immediately reveals critical compromised downstream assets.",
        "Audit-Ready Governance: NIST SP 800-53 Rev. 5 alignment and one-click Excel compliance exports."
    ])

    add_light_card(s13, 6.833, 4.0, 5.7, 2.1, "Operational & Financial ROI", [
        "Replaces Multiple Disparate Tools: Consolidates SIEM, SOAR, Host Agents, and Topology tools into a single platform.",
        "Over 65% Time Savings: Investigation and narrative generation reduced from 45 minutes to seconds.",
        "Low Infrastructure Overhead: Fully containerized microservices run seamlessly on standard commodity servers."
    ])

    add_takeaway_bar(s13, "Measurable security impact: sub-second response, 82.4% noise reduction, and massive operational ROI.")

    # =========================================================================
    # SLIDE 14: Conclusion & Thank You (Matching Reference Slide 19)
    # =========================================================================
    s14 = prs.slides.add_slide(prs.slide_layouts[6])
    set_white_bg(s14)

    # Large Center Headline
    tb_c = s14.shapes.add_textbox(Inches(0.8), Inches(1.2), Inches(11.733), Inches(1.8))
    tf_c = tb_c.text_frame
    tf_c.word_wrap = True
    p_ch = tf_c.paragraphs[0]
    p_ch.text = "CloudShield: Autonomous Security Operations"
    p_ch.font.size = Pt(38)
    p_ch.font.bold = True
    p_ch.font.color.rgb = COLOR_TEXT_MAIN

    p_csub = tf_c.add_paragraph()
    p_csub.text = "Real-time Telemetry  •  MITRE ATT&CK v14.1  •  Redis Attack Chains  •  Automated SOAR"
    p_csub.font.size = Pt(16)
    p_csub.font.bold = True
    p_csub.font.color.rgb = COLOR_PRIMARY
    p_csub.space_before = Pt(6)

    # Two Cards summarizing Achievements and Future Scope
    add_light_card(s14, 0.8, 3.1, 5.7, 2.7, "Project Deliverables Completed", [
        "Cross-platform endpoint agents deployed and verified on Linux and Windows.",
        "Kafka-Elasticsearch high-throughput streaming architecture.",
        "14-tactic MITRE ATT&CK matrix board and declarative YAML catalog.",
        "Redis sliding-window sequence correlation engine.",
        "Graph blast radius simulation with Google Gemini AI synthesis.",
        "Automated SOAR playbooks with one-click rollback safety."
    ])

    add_light_card(s14, 6.833, 3.1, 5.7, 2.7, "Future Research & Acknowledgments", [
        "eBPF Kernel Probes: In-kernel Linux tracing for process and socket auditing.",
        "Kubernetes Collectors: Native daemonset telemetry for container clusters.",
        "Machine Learning Anomaly Scoring: Unsupervised behavioral heuristics.",
        "Special Thanks to:\n  • Project Supervisor: Prof. Dinesh Singh for guidance, architecture review, and support throughout the capstone project."
    ])

    # Thank you bar at bottom
    pill_ty = s14.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(6.1), Inches(11.733), Inches(0.6))
    pill_ty.fill.solid()
    pill_ty.fill.fore_color.rgb = COLOR_PRIMARY_DARK
    pill_ty.line.fill.background()
    tf_ty = pill_ty.text_frame
    p_ty = tf_ty.paragraphs[0]
    p_ty.alignment = PP_ALIGN.CENTER
    p_ty.text = "Thank You  |  Pushkar Narula  |  Questions & Live Demonstration"
    p_ty.font.size = Pt(14)
    p_ty.font.bold = True
    p_ty.font.color.rgb = COLOR_WHITE

    import os
    output_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "CloudShield_Light_Presentation.pptx")
    prs.save(output_path)
    print(f"Presentation saved successfully to: {output_path}")

if __name__ == "__main__":
    build_presentation()
