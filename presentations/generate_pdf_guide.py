import os
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, HRFlowable
)
from reportlab.pdfgen import canvas

class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self.draw_page_decorations(num_pages)
            super().showPage()
        super().save()

    def draw_page_decorations(self, page_count):
        self.saveState()
        # Running header on page 2+
        if self._pageNumber > 1:
            self.setFont("Helvetica-Bold", 8)
            self.setFillColor(colors.HexColor("#3730A3"))
            self.drawString(40, 755, "CloudShield SIEM  |  Complete Project & Slide-by-Slide Study Guide")
            self.setFont("Helvetica", 8)
            self.setFillColor(colors.HexColor("#64748B"))
            self.drawRightString(572, 755, "Pushkar Narula  •  Prof. Dinesh Singh")
            self.setStrokeColor(colors.HexColor("#CBD5E1"))
            self.setLineWidth(0.6)
            self.line(40, 747, 572, 747)

        # Running footer on all pages
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#64748B"))
        self.drawString(40, 28, "CloudShield SIEM  •  Department of Computer Science & Engineering, DCRUST Murthal")
        self.drawRightString(572, 28, f"Page {self._pageNumber} of {page_count}")
        self.setStrokeColor(colors.HexColor("#CBD5E1"))
        self.setLineWidth(0.6)
        self.line(40, 38, 572, 38)
        self.restoreState()

def create_study_guide_pdf(output_filename):
    doc = SimpleDocTemplate(
        output_filename,
        pagesize=letter,
        leftMargin=40,
        rightMargin=40,
        topMargin=52,
        bottomMargin=48
    )

    styles = getSampleStyleSheet()

    # Custom Clean Palette Styles
    c_primary = colors.HexColor("#3730A3")       # Deep Indigo
    c_secondary = colors.HexColor("#4F46E5")     # Royal Indigo
    c_dark = colors.HexColor("#0F172A")          # Slate 900
    c_body = colors.HexColor("#1E293B")          # Slate 800
    c_muted = colors.HexColor("#64748B")         # Slate 500
    c_card_bg = colors.HexColor("#F8FAFC")       # Soft slate
    c_border = colors.HexColor("#CBD5E1")        # Border
    c_indigo_light = colors.HexColor("#EEF2FF")  # Indigo tint
    c_amber_light = colors.HexColor("#FEF3C7")   # Amber tint
    c_green_light = colors.HexColor("#ECFDF5")   # Emerald tint

    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=22,
        leading=26,
        textColor=c_dark,
        spaceAfter=4
    )

    sub_title_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=16,
        textColor=c_secondary,
        spaceAfter=12
    )

    h1_style = ParagraphStyle(
        'Header1',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=14,
        leading=18,
        textColor=colors.white,
        spaceAfter=0
    )

    h2_style = ParagraphStyle(
        'Header2',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=12,
        leading=16,
        textColor=c_primary,
        spaceBefore=10,
        spaceAfter=4
    )

    h3_style = ParagraphStyle(
        'Header3',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=10.5,
        leading=14,
        textColor=c_dark,
        spaceBefore=6,
        spaceAfter=2
    )

    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9.5,
        leading=13.5,
        textColor=c_body,
        spaceAfter=5
    )

    bullet_style = ParagraphStyle(
        'BulletText',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=c_body,
        spaceAfter=3,
        leftIndent=12
    )

    callout_text = ParagraphStyle(
        'CalloutText',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=c_dark
    )

    def make_section_banner(title_text):
        p = Paragraph(f"<b>{title_text.upper()}</b>", h1_style)
        t = Table([[p]], colWidths=[532])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), c_primary),
            ('TOPPADDING', (0,0), (-1,-1), 6),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('LEFTPADDING', (0,0), (-1,-1), 10),
            ('RIGHTPADDING', (0,0), (-1,-1), 10),
            ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
        ]))
        return t

    def make_card(content_list, bg_color=c_card_bg, border_color=c_border):
        data = [[c] for c in content_list]
        t = Table(data, colWidths=[532])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), bg_color),
            ('BOX', (0,0), (-1,-1), 1, border_color),
            ('TOPPADDING', (0,0), (-1,-1), 8),
            ('BOTTOMPADDING', (0,0), (-1,-1), 8),
            ('LEFTPADDING', (0,0), (-1,-1), 10),
            ('RIGHTPADDING', (0,0), (-1,-1), 10),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
        ]))
        return t

    def make_slide_card(slide_num, slide_title, what_it_shows, easy_meaning, key_points, viva_qa):
        p_head = Paragraph(f"<b>SLIDE {slide_num}: {slide_title}</b>", ParagraphStyle(
            'SlideHead', fontName='Helvetica-Bold', fontSize=11, leading=14, textColor=c_primary
        ))
        p_shows = Paragraph(f"<b>• What is visible on this slide:</b> {what_it_shows}", body_style)
        p_meaning = Paragraph(f"<b>• Easy Explanation (In Plain Words):</b> {easy_meaning}", body_style)
        
        points_paras = [Paragraph("<b>• Key Concepts to Understand:</b>", body_style)]
        for pt in key_points:
            points_paras.append(Paragraph(f"&nbsp;&nbsp;&nbsp;&nbsp;→ <b>{pt[0]}:</b> {pt[1]}", bullet_style))
        
        p_qa = Paragraph(f"<b>💡 Potential Exam / Viva Question:</b><br/><b>Q:</b> <i>{viva_qa[0]}</i><br/><b>A (Simple Answer):</b> {viva_qa[1]}", callout_text)
        
        box_qa = Table([[p_qa]], colWidths=[510])
        box_qa.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), c_amber_light),
            ('BOX', (0,0), (-1,-1), 0.8, colors.HexColor("#F59E0B")),
            ('TOPPADDING', (0,0), (-1,-1), 5),
            ('BOTTOMPADDING', (0,0), (-1,-1), 5),
            ('LEFTPADDING', (0,0), (-1,-1), 8),
            ('RIGHTPADDING', (0,0), (-1,-1), 8),
        ]))

        flowables = [p_head, Spacer(1, 3), p_shows, Spacer(1, 2), p_meaning, Spacer(1, 2)]
        flowables.extend(points_paras)
        flowables.extend([Spacer(1, 4), box_qa])

        card_table = Table([[flowables]], colWidths=[532])
        card_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,-1), c_card_bg),
            ('BOX', (0,0), (-1,-1), 1, c_border),
            ('TOPPADDING', (0,0), (-1,-1), 8),
            ('BOTTOMPADDING', (0,0), (-1,-1), 8),
            ('LEFTPADDING', (0,0), (-1,-1), 10),
            ('RIGHTPADDING', (0,0), (-1,-1), 10),
        ]))
        return KeepTogether([card_table, Spacer(1, 10)])

    story = []

    # =========================================================================
    # HEADER / COVER BANNER
    # =========================================================================
    p_meta = Paragraph("<b>CAPSTONE PROJECT DEFENSE STUDY GUIDE</b>", ParagraphStyle('Sub', fontName='Helvetica-Bold', fontSize=10, textColor=c_secondary))
    story.append(p_meta)
    story.append(Spacer(1, 2))
    story.append(Paragraph("CloudShield SIEM — Complete Project & Slide Study Guide", title_style))
    story.append(Paragraph("Autonomous Security Operations Center (SOC) & Real-Time Threat Detection Platform", sub_title_style))

    # Meta Box
    meta_content = [
        Paragraph("<b>Project Details:</b>", ParagraphStyle('M1', fontName='Helvetica-Bold', fontSize=9.5, textColor=c_primary)),
        Paragraph("<b>• Project Supervisor:</b> Prof. Dinesh Singh (Department of Computer Science & Engineering)", body_style),
        Paragraph("<b>• Author:</b> Pushkar Narula", body_style),
        Paragraph("<b>• Institution:</b> Deenbandhu Chhotu Ram University of Science and Technology (DCRUST), Murthal", body_style),
        Paragraph("<b>• Purpose of this Document:</b> Written in plain, non-intimidating English so you can understand the entire project inside out, explain each PowerPoint slide with confidence, and answer teacher viva questions effortlessly.", ParagraphStyle('M2', fontName='Helvetica-Oblique', fontSize=9, textColor=c_dark))
    ]
    story.append(make_card(meta_content, bg_color=c_indigo_light, border_color=c_secondary))
    story.append(Spacer(1, 14))

    # =========================================================================
    # PART 1: MASTER OVERVIEW
    # =========================================================================
    story.append(make_section_banner("Part 1: Complete Project Overview (Easy Language)"))
    story.append(Spacer(1, 10))

    # 1.1 What is the Project?
    story.append(Paragraph("1. What is CloudShield SIEM? (What is the Project?)", h2_style))
    story.append(Paragraph(
        "<b>In One Sentence:</b> CloudShield SIEM is an all-in-one, autonomous cybersecurity software platform that acts as the "
        "<i>central control room and digital security guard</i> for an organization's computers, servers, and cloud infrastructure.", body_style
    ))
    story.append(Paragraph(
        "<b>The Smart Building / Airport Control Room Analogy:</b><br/>"
        "Think of a modern airport or bank. It has hundreds of CCTV cameras, smoke detectors, and keycard scanners on every door. "
        "Instead of having one human watch 500 screens at the same time, all cameras feed into a single <b>Central Control Room</b>. "
        "When an alarm trips, the system instantly spots the danger, alerts the chief of security, and locks the security gates automatically in seconds.<br/>"
        "<b>CloudShield is that Central Control Room for computer systems:</b> It places lightweight software sensors (agents) on every Linux machine, "
        "Windows PC, and AWS Cloud account. It continuously gathers all activity logs, connects the clues in real time, and automatically locks out hackers "
        "in under 3 seconds without waiting for a human operator.", body_style
    ))
    story.append(Paragraph("<b>The Three Core Pillars of the Project:</b>", h3_style))
    story.append(Paragraph("• <b>Pillar 1: The Eyes & Ears (Universal Log Ingestion):</b> Collects security logs from Windows, Linux, and AWS and translates them into one unified, searchable language (Elastic Common Schema).", bullet_style))
    story.append(Paragraph("• <b>Pillar 2: The Detective Brain (Real-Time Correlation):</b> Evaluates events against 19+ detection rules across the MITRE ATT&CK framework and uses Redis timers to catch real multi-step cyberattacks while ignoring accidental typos.", bullet_style))
    story.append(Paragraph("• <b>Pillar 3: The First Responder (Autonomous SOAR & AI):</b> Maps out what other machines can be reached, uses Google Gemini AI to write an incident summary in plain English, and automatically isolates compromised machines in under 3 seconds.", bullet_style))
    story.append(Spacer(1, 6))

    # 1.2 Why We Built It
    story.append(Paragraph("2. Why Did We Build This Project? (The Real-World Problem & Motivation)", h2_style))
    story.append(Paragraph(
        "Think of a company where different security systems speak completely different languages: one speaks only French (Linux), "
        "one speaks only German (Windows), and one speaks only Japanese (AWS Cloud). "
        "If a burglar attempts to break a side window (Linux), then tries an elevator keycard (Windows), and finally downloads vault files (AWS), "
        "none of the guards talk to each other. Each guard sees only a tiny harmless clue. The burglar gets away! "
        "This is exactly what happens in computer security today:", body_style
    ))
    story.append(Paragraph("• <b>Every Operating System Speaks a Different Language:</b> Linux outputs plain text logs (`/var/log/auth.log`), Windows outputs XML binary records (`Event ID 4625`), and AWS outputs complex nested JSON (`CloudTrail`). Writing searches across them is a nightmare.", bullet_style))
    story.append(Paragraph("• <b>Alert Fatigue (90%+ False Alarms):</b> Old SIEM tools ring an alarm every time an employee mistypes a password. Security guards get tired of false alarms and start ignoring them. What we actually care about is when someone fails 50 passwords, gets in, and immediately runs `sudo` to become root.", bullet_style))
    story.append(Paragraph("• <b>No Context (Blast Radius):</b> If a web server gets hacked, security guards don't know what high-value customer databases or financial servers the hacker can reach from there.", bullet_style))
    story.append(Paragraph("• <b>Human Response is Way Too Slow:</b> When a machine is hacked at 2 AM, it takes humans 2 to 4 hours to wake up, check tickets, and isolate the server. By then, the data is already stolen.", bullet_style))
    story.append(Spacer(1, 6))

    # 1.3 What We Built
    story.append(Paragraph("3. What Exactly Have We Implemented? (The 7 Core Systems)", h2_style))
    story.append(Paragraph(
        "We built <b>CloudShield SIEM</b>—a complete, all-in-one software platform that acts as the supreme security control center. "
        "Here are the 7 core components we created:", body_style
    ))
    story.append(Paragraph("1. <b>Lightweight Smart Agents (`endpoint_agent.py`):</b> A tiny Python script that runs on Linux and Windows computers. It reads security logs in real time. If the network goes down, it saves logs in a local SQLite file and replays them automatically when internet returns—meaning <i>zero lost logs</i>.", bullet_style))
    story.append(Paragraph("2. <b>Universal Translator (ECS Normalizer):</b> Converts messy Linux, Windows, and AWS logs into one universal standard schema called <b>Elastic Common Schema (ECS)</b>. Fields like `user.name`, `source.ip`, and `event.action` become identical across all machines.", bullet_style))
    story.append(Paragraph("3. <b>High-Speed Traffic Shock Absorber (Apache Kafka):</b> A queuing highway that handles thousands of incoming log events per second so our database never crashes during a massive attack.", bullet_style))
    story.append(Paragraph("4. <b>Smart Sequence Detective (Redis CEP):</b> Uses Redis as a stopwatch. It tracks attack sequences (e.g. Failed Login → Success Login → Admin Sudo) within 300 seconds. If an attack steps happen in order, an alarm sounds. If it was just a random typo, it safely ignores it (reducing noise by <b>82.4%</b>).", bullet_style))
    story.append(Paragraph("5. <b>Attack Map & Google Gemini AI:</b> An interactive visual network map (ReactFlow) showing which computers connect to what. When an asset is hacked, Google Gemini AI analyzes the map and writes a clear summary in plain English explaining what happened and what databases are in danger.", bullet_style))
    story.append(Paragraph("6. <b>Automatic Emergency Brake (SOAR):</b> In less than 3 seconds after an alarm fires, CloudShield automatically cuts off the hacked machine from the network (Host Isolation) or disables the stolen cloud key (IAM Revocation). It also includes a 1-click 'Undo' button if it was a false alarm.", bullet_style))
    story.append(Paragraph("7. <b>Visual SOC Dashboard:</b> A clean web console (React 18) featuring an authentic replica of the official 14-column <b>MITRE ATT&CK Matrix</b>, endpoint health monitors, live case management, and 1-click Excel sheet audit downloads.", bullet_style))
    story.append(Spacer(1, 6))

    # 1.4 Complete Working of the Project
    story.append(Paragraph("4. Complete Working of the Project (How It Operates)", h2_style))
    story.append(Paragraph(
        "To understand how CloudShield SIEM works, we can look at it in two ways: <b>The 8 Technical Stages</b> (what happens inside the software), and a <b>Real-Life Cyberattack Scenario</b> (what happens during a real attack).", body_style
    ))
    story.append(Paragraph("<b>A. The 8 Internal Technical Stages:</b>", ParagraphStyle('SubH', fontName='Helvetica-Bold', fontSize=10, textColor=c_primary)))
    story.append(Paragraph("• <b>Stage 1: Log Generation on Monitored Endpoint:</b> An activity happens on a monitored machine (e.g., someone attempts an SSH login on Linux or a user logs into Windows). The operating system writes this into its local security log file.", bullet_style))
    story.append(Paragraph("• <b>Stage 2: Agent Tailing & Local SQLite Spooling:</b> The `endpoint_agent.py` script continuously watches the log file. It reads the new line instantly and saves it into its local SQLite database (`agent-state.db`) so no logs are lost even during network disconnects.", bullet_style))
    story.append(Paragraph("• <b>Stage 3: Gateway Ingestion & ECS Normalization:</b> The agent sends batches of logs over HTTPS using a secret VM Token. CloudShield's FastAPI gateway verifies the token and converts the log into universal <b>Elastic Common Schema (ECS)</b> JSON (`source.ip`, `user.name`, `event.action`, `event.outcome`) with a SHA-256 deduplication hash.", bullet_style))
    story.append(Paragraph("• <b>Stage 4: Apache Kafka Buffering:</b> The gateway pushes the standardized JSON event into our Apache Kafka message broker (Topic: `siem-telemetry`). This acts as a shock absorber so the system never crashes during heavy brute-force traffic.", bullet_style))
    story.append(Paragraph("• <b>Stage 5: Detection Engine & Stateful Stopwatch (Redis):</b> Dedicated Python detection workers pull events from Kafka and check them against 19+ declarative YAML detection rules. If an attack pattern matches, Redis starts a 300-second countdown timer (State: PROBING). If subsequent attack steps occur before the timer runs out, it advances to BREACHED, then ROOT ESCALATION.", bullet_style))
    story.append(Paragraph("• <b>Stage 6: Log Search Indexing & Alert Storage:</b> The raw log is indexed into Elasticsearch 8.19 (`siem-logs` index) so SOC analysts can search it in milliseconds. Confirmed security alerts are saved in the relational database (`cloudshield.db`).", bullet_style))
    story.append(Paragraph("• <b>Stage 7: Asset Topology & AI Blast Radius Analysis:</b> CloudShield checks its network topology graph (ReactFlow) to see what other servers, databases, or IAM credentials the compromised machine can reach. It sends sanitized connection metadata to <b>Google Gemini AI</b>, which writes an executive briefing explaining the breach in under 10 seconds.", bullet_style))
    story.append(Paragraph("• <b>Stage 8: Autonomous SOAR Containment (&lt; 3 Seconds):</b> If the incident is High or Critical, the built-in SOAR engine executes containment immediately: it isolates the victim machine into a quarantine security group, cuts network access, attaches a DenyAll cloud policy, and logs the action in an immutable audit ledger with a 1-click Undo button.", bullet_style))
    story.append(Spacer(1, 4))

    story.append(Paragraph("<b>B. Real-Life Cyberattack Scenario (Step-by-Step Story):</b>", ParagraphStyle('SubH2', fontName='Helvetica-Bold', fontSize=10, textColor=c_secondary)))
    story.append(Paragraph("1. <b>Minute 00:00 (The Attack Begins):</b> A hacker on Kali Linux launches Hydra to guess SSH passwords on our Linux web server (`192.168.153.133`). Hydra fires 50 wrong passwords.", bullet_style))
    story.append(Paragraph("2. <b>Minute 00:02 (Detection & Timer Starts):</b> The agent reads the failed password attempts. The detection worker fires `RULE-VM-LINUX-AUTH-FAIL`. Redis starts a 300-second timer marking the machine state as <i>PROBING</i>.", bullet_style))
    story.append(Paragraph("3. <b>Minute 00:03 (The Intruder Gets In):</b> The hacker finally guesses the right password (`user1:password123`) and logs in successfully. CloudShield matches Step 2 of the kill chain and advances the Redis state to <i>BREACHED</i>.", bullet_style))
    story.append(Paragraph("4. <b>Minute 00:04 (Privilege Escalation):</b> The hacker tries to become administrator by executing `sudo su`. The agent catches the sudo command and matches Step 3 (<i>ROOT ESCALATION</i>).", bullet_style))
    story.append(Paragraph("5. <b>Minute 00:05 (Instant Response):</b> Because all three steps occurred within 300 seconds, CloudShield raises a Critical Alert (`CHAIN-LINUX-LOGIN-SUDO`). The SOAR engine reassigns the victim machine to an isolated network quarantine. The hacker's SSH connection is killed instantly in <b>1.8 seconds</b>. The breach is contained before any files can be downloaded!", bullet_style))
    story.append(Spacer(1, 6))

    # 1.5 Tech Stack Table
    story.append(Paragraph("5. Technology Stack Used & Why We Chose Each Tool", h2_style))
    
    t_data = [
        [Paragraph("<b>Component / Layer</b>", ParagraphStyle('TH', fontName='Helvetica-Bold', fontSize=8.5, textColor=colors.white)),
         Paragraph("<b>Technology Used</b>", ParagraphStyle('TH', fontName='Helvetica-Bold', fontSize=8.5, textColor=colors.white)),
         Paragraph("<b>Why We Chose It (Simple Reason)</b>", ParagraphStyle('TH', fontName='Helvetica-Bold', fontSize=8.5, textColor=colors.white))],
        [Paragraph("<b>Monitored Agents</b>", body_style), Paragraph("Python 3 + SQLite", body_style), Paragraph("Requires zero installation of heavy frameworks; runs on both Linux and Windows using under 15MB RAM.", body_style)],
        [Paragraph("<b>Message Buffer</b>", body_style), Paragraph("Apache Kafka 3.9", body_style), Paragraph("High-speed buffer; prevents server crashes when thousands of brute-force logs flood in.", body_style)],
        [Paragraph("<b>Backend API</b>", body_style), Paragraph("FastAPI (Python 3.11)", body_style), Paragraph("Blazing fast asynchronous web framework with automatic data validation and low latency.", body_style)],
        [Paragraph("<b>Stateful Correlation</b>", body_style), Paragraph("Redis 7.4 (In-Memory)", body_style), Paragraph("Acts as an ultra-fast in-memory stopwatch to remember multi-step attack chains for 300 seconds.", body_style)],
        [Paragraph("<b>Log Search Storage</b>", body_style), Paragraph("Elasticsearch 8.19", body_style), Paragraph("Industry-standard search engine that lets analysts search millions of logs in milliseconds.", body_style)],
        [Paragraph("<b>Frontend Console</b>", body_style), Paragraph("React 18 + Vite + Tailwind", body_style), Paragraph("Zero-lag, responsive single-page web app with smooth animations and dark/light themes.", body_style)],
        [Paragraph("<b>Topology Graph</b>", body_style), Paragraph("ReactFlow Canvas", body_style), Paragraph("Renders interactive visual node graphs of machines, databases, and network connections.", body_style)],
        [Paragraph("<b>Artificial Intelligence</b>", body_style), Paragraph("Google Gemini API", body_style), Paragraph("Translates complicated graph links into simple, professional executive summaries for managers.", body_style)],
        [Paragraph("<b>Deployment</b>", body_style), Paragraph("Docker & Docker Compose", body_style), Paragraph("Packages all 7 microservices so the entire project launches on any computer with 1 command.", body_style)]
    ]
    tech_table = Table(t_data, colWidths=[110, 130, 292])
    tech_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), c_primary),
        ('GRID', (0,0), (-1,-1), 0.5, c_border),
        ('ROWBACKGROUNDS', (0,1), (-1,-1), [colors.white, c_card_bg]),
        ('TOPPADDING', (0,0), (-1,-1), 4),
        ('BOTTOMPADDING', (0,0), (-1,-1), 4),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(tech_table)
    story.append(Spacer(1, 10))

    # 1.6 How CloudShield is Different
    story.append(Paragraph("6. How is CloudShield Different from Industry Platforms?", h2_style))
    story.append(Paragraph("Commercial tools like <b>Splunk</b>, <b>IBM QRadar</b>, or <b>AWS GuardDuty</b> are either extremely expensive, very slow, or work only in closed cloud ecosystems:", body_style))
    story.append(Paragraph("• <b>Compared to Splunk / ELK:</b> Splunk charges thousands of dollars per gigabyte of logs and needs heavy manual regex parsing plugins. Splunk runs searches every 5 to 15 minutes, which means an attacker has already completed their breach before the alert even fires. CloudShield correlates in real time in sub-120 milliseconds.", bullet_style))
    story.append(Paragraph("• <b>Compared to AWS GuardDuty:</b> GuardDuty works only inside AWS. It has no idea what is happening inside your local company Linux servers or Windows laptops. CloudShield unites both under one roof.", bullet_style))
    story.append(Paragraph("• <b>Compared to Dedicated SOAR Products:</b> Tools like Splunk Phantom or Palo Alto Cortex XSOAR are separate products that cost tens of thousands of dollars. CloudShield has automated response built right into the platform at zero extra cost.", bullet_style))
    story.append(Spacer(1, 6))

    # 1.7 Limitations and Future Scope
    story.append(Paragraph("7. Limitations and Future Scope", h2_style))
    story.append(Paragraph("<b>Honest Limitations of the Current Prototype:</b>", h3_style))
    story.append(Paragraph("• The endpoint agent currently watches text log files and Windows Event Viewer. If a root hacker deletes log files before the agent reads them, logs could be lost (addressed by our file-tamper rule, but kernel-level watching is better).", bullet_style))
    story.append(Paragraph("• Automated AWS containment requires valid AWS credentials and pre-configured Security Groups in the user's AWS account.", bullet_style))
    story.append(Paragraph("<b>Future Scope (What can be added next):</b>", h3_style))
    story.append(Paragraph("• <b>eBPF Kernel Probes:</b> Move the agent directly inside the Linux operating system kernel so it intercepts hacker commands before they even touch disk.", bullet_style))
    story.append(Paragraph("• <b>Kubernetes Telemetry:</b> Add a DaemonSet collector to monitor microservice pods and Docker container clusters in the cloud.", bullet_style))
    story.append(Paragraph("• <b>Machine Learning Anomaly Detection (UEBA):</b> Use machine learning (Isolation Forests) to learn normal employee behavior and spot weird midnight logins without needing explicit manual rules.", bullet_style))
    story.append(Spacer(1, 14))

    # =========================================================================
    # PART 2: SLIDE-BY-SLIDE EASY EXPLANATIONS
    # =========================================================================
    story.append(make_section_banner("Part 2: Slide-by-Slide Easy Explanations (Slides 1 to 14)"))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "<i>Below is a complete breakdown of every slide in our presentation deck. "
        "Use this to understand exactly what each diagram represents, what to explain in simple words, "
        "and how to answer questions from teachers or evaluators without getting nervous.</i>", body_style
    ))
    story.append(Spacer(1, 8))

    # SLIDE 1
    story.append(make_slide_card(
        1, "Title Slide & Project Overview",
        "Official title 'CloudShield SIEM', author Pushkar Narula, supervisor Prof. Dinesh Singh, and DCRUST Murthal affiliation.",
        "This is the opening slide that introduces the project. It clearly establishes that CloudShield SIEM is a complete Next-Gen SIEM & SOAR platform built from scratch by Pushkar Narula under Prof. Dinesh Singh's guidance.",
        [
            ("Core Theme", "Autonomous Security Operations Center (SOC) that combines log collection, threat detection, and instant automated response."),
            ("Scope", "End-to-end architecture covering ingestion, correlation, visualization, AI narratives, and automated response.")
        ],
        ("What does SIEM and SOAR stand for?",
         "SIEM stands for 'Security Information and Event Management' (collecting and analyzing logs). SOAR stands for 'Security Orchestration, Automation and Response' (automatically taking action to block the threat).")
    ))

    # SLIDE 2
    story.append(make_slide_card(
        2, "System Context & Multi-Source Telemetry Ingestion",
        "A central purple circle (CloudShield Core 0.0) with four boxes connected around it: VM Endpoints & AWS Cloud on the left, SOC Analyst & Gemini AI on the right.",
        "This slide shows the boundaries of our system—what goes in and what comes out. Raw logs from Linux, Windows, and AWS enter the central engine, and actionable security alerts, interactive dashboards, and automated blocks come out.",
        [
            ("Inputs (Left)", "Linux authentication logs, Windows Event Viewer XML, and AWS CloudTrail/VPC Flow logs."),
            ("Outputs (Right)", "React 18 Web Console for security analysts, Google Gemini AI incident summaries, and automated host isolation commands.")
        ],
        ("Why is this called a System Context diagram?",
         "Because it looks at the system as a single black box (Process 0.0) and shows all outside actors and services that talk to it.")
    ))

    # SLIDE 3
    story.append(make_slide_card(
        3, "Containerized Microservices Architecture & Tiers",
        "Four horizontal colored tiers stacked vertically: Tier 1 (Producers), Tier 2 (Ingestion Gateway), Tier 3 (Detection Engine), and Tier 4 (SOAR & Console).",
        "This slide proves that CloudShield is not a messy single script, but a modern microservices architecture running inside Docker containers. Each tier has one dedicated job, meaning if one part gets busy, the other parts keep running smoothly.",
        [
            ("Tier 1 (Producers)", "Lightweight Python agents installed on virtual machines collecting logs."),
            ("Tier 2 (Gateway & Broker)", "FastAPI ingestion gateway + Apache Kafka 3.9 message queue to buffer high traffic."),
            ("Tier 3 (Core Analytics)", "Detection worker executing 19+ YAML rules, Redis tracking attack chains, and Elasticsearch indexing logs."),
            ("Tier 4 (Operations)", "React 18 web dashboard, Google Gemini AI summaries, and automated response actions.")
        ],
        ("Why run this inside Docker microservices?",
         "It provides fault isolation (if the dashboard crashes, detection still works) and makes deployment seamless across any laptop or cloud server.")
    ))

    # SLIDE 4
    story.append(make_slide_card(
        4, "Control Flow & Data Processing Pipeline",
        "Five numbered process boxes (1.0 Ingestion to 5.0 SOAR) connected to four storage cylinders (Kafka, Redis, Elasticsearch, SQLite).",
        "This slide shows the step-by-step journey of a single log message from the moment it is generated until an attacker is blocked. It explains how raw text turns into structured data, then into an alert, and finally into an automated containment action.",
        [
            ("Process 1.0 & 2.0", "Verifies the endpoint token and converts messy logs into standard ECS JSON with SHA-256 deduplication."),
            ("Data Stores D1 & D2", "D1 (Kafka) queues events safely; D2 (Redis) tracks multi-step attack sequences in memory."),
            ("Data Stores D3 & D4", "D3 (Elasticsearch) stores logs for lightning-fast search; D4 (SQLite) stores user cases, rules, and audit history.")
        ],
        ("What does ECS Normalization mean?",
         "ECS stands for Elastic Common Schema. It converts different log formats so that a Windows logon and a Linux login both use the same variable name: `user.name` and `source.ip`.")
    ))

    # SLIDE 5
    story.append(make_slide_card(
        5, "Endpoint Telemetry Collection & Agent Pipeline",
        "A 6-step horizontal pipeline (Tailing → Regex → SQLite Spool → HTTPS → Normalizer → Kafka) with two technical cards below explaining offline spooling.",
        "This slide explains how our agent works on victim machines. Its biggest highlight is **offline resilience**: if an attacker unplugs the network cable, the agent doesn't crash or lose logs; it saves them in a local SQLite database and replays them when reconnected.",
        [
            ("Zero Lost Logs", "Embedded SQLite spool (`agent-state.db`) holds logs offline and uploads in batches of 100 once reconnected."),
            ("Ultra Lightweight", "Built in pure Python with zero heavy dependencies; consumes under 15MB RAM and under 1% CPU on monitored machines.")
        ],
        ("How does the agent know where it stopped reading if the machine reboots?",
         "It saves its exact byte offset in the local SQLite database. When restarted, it resumes reading from the exact byte it left off.")
    ))

    # SLIDE 6
    story.append(make_slide_card(
        6, "MITRE ATT&CK® Enterprise Threat Detection Engine",
        "A purple top ribbon listing all 14 official MITRE tactics from Reconnaissance to Impact, followed by a 5-step rule evaluation flowchart.",
        "This slide demonstrates that our detection logic isn't made-up; it maps directly to the global gold standard in cybersecurity—the **MITRE ATT&CK Enterprise Matrix v14.1**. Every attack rule we write is categorized under one of the 14 tactics.",
        [
            ("14 Tactics Ribbon", "Covers everything: Reconnaissance, Initial Access, Execution, Privilege Escalation, Defense Evasion, Exfiltration, etc."),
            ("Declarative YAML Rules", "Rules are stored in simple YAML files. Security staff can add a new rule through the dashboard without restarting any servers.")
        ],
        ("What is MITRE ATT&CK?",
         "It is a globally recognized knowledge base of real-world hacker tactics and techniques maintained by the MITRE corporation to help defenders understand adversary behavior.")
    ))

    # SLIDE 7
    story.append(make_slide_card(
        7, "Stateful Sequence Detection & Kill-Chain Correlation",
        "A state machine with 4 boxes: State 0 (Idle) → State 1 (Probing) → State 2 (Breached) → State 3 (Root Esc), plus an amber 300-second timeout box.",
        "This is one of the most intelligent parts of our project. Instead of raising an alarm for every single mistake, CloudShield watches the **entire sequence of events**. It requires multiple attack steps to happen in order within 300 seconds before sounding an alarm.",
        [
            ("The 3-Step Chain", "Step 1: Failed SSH password → Step 2: Successful login → Step 3: Immediate `sudo` root command."),
            ("The 300s Timeout", "If a user mistypes a password and leaves, Redis waits 300 seconds and automatically forgets it. This cuts false alarms by **82.4%**!")
        ],
        ("Why use Redis for this instead of a SQL database?",
         "Redis is an in-memory database that operates in microseconds and has built-in automatic key expiration (TTL), making it perfect for real-time timers.")
    ))

    # SLIDE 8
    story.append(make_slide_card(
        8, "Asset Topology Graph & Blast Radius Analysis",
        "An attack graph canvas on the left showing network nodes (`Bastion` → `Web Server` → `API Backend` → `Database`), and a Google Gemini AI card on the right.",
        "This slide shows what happens after an alert fires. CloudShield calculates the **blast radius**—showing which upstream machines the attacker came from, and which downstream databases are in danger. Google Gemini AI turns this graph into a simple English executive briefing.",
        [
            ("Interactive ReactFlow Graph", "Visualizes reachability between EC2 instances, bastion jump hosts, IAM roles, and S3 vaults."),
            ("Google Gemini AI Integration", "Translates complex graph theory connections into a 4-part summary: Impact Narrative, Dependencies, Hypotheses, and Evidence Gaps in under 10 seconds.")
        ],
        ("Is customer data sent to Google Gemini?",
         "No. Only sanitized asset names and connection types are sent; private passwords, customer logs, and credentials never leave the local platform.")
    ))

    # SLIDE 9
    story.append(make_slide_card(
        9, "Automated Incident Triage & SOAR Response Playbooks",
        "A decision flowchart (Alert → Severity ≥ High? → Policy Check → Sub-second Execution) followed by 3 playbook cards: Host Isolation, IAM Revoke, and IP Block.",
        "This slide explains our automated emergency response (SOAR). When a high-severity breach is confirmed, CloudShield doesn't wait for human operators to wake up. It executes pre-approved security playbooks in under 3 seconds.",
        [
            ("Playbook A (Host Isolation)", "Instantly moves the infected VM to an isolated quarantine security group, cutting network traffic while keeping it on for forensics."),
            ("Playbook B (IAM Revocation)", "Attaches an instant `DenyAll` policy to stolen AWS keys so they stop working immediately."),
            ("Playbook C (Perimeter IP Block)", "Injects a firewall drop rule against external hacker IP addresses, with a 1-click 'Undo' button in the dashboard.")
        ],
        ("Why not just shut down the infected computer?",
         "Shutting it down erases RAM memory where hacker malware and encryption keys live. Isolating the network keeps the evidence intact for police and forensic analysts.")
    ))

    # SLIDE 10
    story.append(make_slide_card(
        10, "Security Operations Center (SOC) Console Modules",
        "Four neat cards: 14-Column MITRE Matrix, Endpoint Telemetry Hub, Incident Case Hub, Compliance & Audit Export, with a frontend technology bar below.",
        "This slide showcases the web user interface that security analysts use every day. It provides a single glass pane to view endpoints, analyze MITRE techniques, triage security cases, and export audit sheets for regulatory compliance.",
        [
            ("MITRE Tactical Matrix", "An exact visual replica of attack.mitre.org with 14 columns, active rule chips, and an in-browser New Rule editor."),
            ("Compliance Excel Export", "One-click streaming export of all administrative and security actions into an Excel spreadsheet satisfying NIST AU-6 audit standards.")
        ],
        ("What frontend framework powers this dashboard?",
         "React 18 and Vite with Tailwind CSS, providing sub-millisecond tab switching and live WebSocket event streams.")
    ))

    # SLIDE 11
    story.append(make_slide_card(
        11, "Multi-VM Validation Lab & Purple-Team Scenarios",
        "Four top cards for 4 virtual machines on subnet `192.168.153.0/24` (SIEM Core, Kali Linux, Ubuntu Target, Windows Target) and an attack results ledger below.",
        "This slide proves that CloudShield was not tested on fake mock data. We set up a real 4-machine virtual network and used **Kali Linux** with real hacker tools (Hydra, Metasploit, Nmap) to attack our victim machines, successfully catching every attack.",
        [
            ("The 4 Lab Nodes", "SIEM Host (`.130`), Kali Linux Attacker (`.132`), Ubuntu Victim (`.133`), and Windows 10 Victim (`.134`)."),
            ("Tested Scenarios", "1. Hydra SSH Brute Force (caught in 2.8s) | 2. Sudo Privilege Escalation | 3. Shadow User Creation | 4. Log File Tampering Deletion.")
        ],
        ("What is a Purple-Team exercise?",
         "A test where the attacking team (Red Team) and the defending team (Blue Team) work together to validate that detection tools actually catch real attacks.")
    ))

    # SLIDE 12
    story.append(make_slide_card(
        12, "Capability Comparison with Industry Solutions",
        "A clear 4-column comparison table comparing CloudShield against Traditional SIEMs (Splunk/ELK) and Cloud-Native SIEMs (AWS GuardDuty).",
        "This slide highlights our competitive advantage. It explains why CloudShield is superior for hybrid environments: unlike Splunk which requires expensive plugins and slow batch queries, and unlike GuardDuty which works only in AWS, CloudShield provides unified ingestion, real-time CEP correlation, and built-in SOAR in one platform.",
        [
            ("Key Differentiators", "Native ECS Schema across clouds & endpoints, Redis-powered sub-second CEP, ReactFlow blast radius scoring, and built-in SOAR response playbooks."),
            ("Key Takeaway Banner", "CloudShield delivers an all-in-one platform: ingestion, detection, correlation, AI and response.")
        ],
        ("Can GuardDuty monitor on-premise Windows servers?",
         "No, GuardDuty is an AWS-only cloud service. CloudShield monitors both local VMs and cloud environments simultaneously.")
    ))

    # SLIDE 13
    story.append(make_slide_card(
        13, "System Performance Benchmarks & Operational Metrics",
        "A 5-stage latency waterfall across the top (<15ms, <25ms, <20ms, <30ms, <30ms) and 4 big metric badges below (>1,200 ev/s, <120ms latency, 82.4% noise reduction, <3s response).",
        "This slide presents our hard performance numbers. It proves that an event travels through our entire pipeline—from the moment an attacker presses enter on a victim machine to the moment the alert appears on our dashboard—in **under 120 milliseconds**.",
        [
            ("Throughput", "Sustained capacity of over 1,200 events per second per container with zero dropped messages."),
            ("Noise Cut & MTTR", "82.4% alert noise reduction via stateful correlation, and under 3-second Mean Time to Respond (MTTR) via automated playbooks.")
        ],
        ("What does MTTR stand for?",
         "MTTR stands for 'Mean Time to Respond'—the average time it takes from discovering an attack to successfully containing it.")
    ))

    # SLIDE 14
    story.append(make_slide_card(
        14, "Project Outcomes, Deliverables & Conclusion",
        "Two comprehensive cards summarizing verified project deliverables and future scope, followed by an acknowledgment to Prof. Dinesh Singh and a Thank You banner.",
        "This is our concluding slide. It wraps up the presentation by summarizing that all planned technical deliverables were successfully engineered, tested, and validated. It thanks our supervisor Prof. Dinesh Singh and invites the panel for questions and live demonstration.",
        [
            ("Summary of Deliverables", "Engineered Docker microservices, zero-dependency agents, Kafka streaming, 14-tactic MITRE rules, Redis CEP, ReactFlow graph with Gemini AI, and automated SOAR."),
            ("Future Scope", "eBPF kernel probes, Kubernetes DaemonSet container ingest, and unsupervised machine learning (UEBA).")
        ],
        ("What is your biggest personal achievement in this project?",
         "Building a complete, production-grade security platform that connects real endpoint agents to a message streaming pipeline and performs automated containment in under 3 seconds.")
    ))

    doc.build(story, canvasmaker=NumberedCanvas)
    print(f"Study Guide PDF successfully generated at: {output_filename}")

if __name__ == "__main__":
    out_pdf = os.path.join(os.path.dirname(os.path.abspath(__file__)), "CloudShield_Study_Guide.pdf")
    create_study_guide_pdf(out_pdf)
