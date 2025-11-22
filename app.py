#!/usr/bin/env python3
# app.py - Phish Hunter (safe demo)
from flask import Flask, request, render_template, jsonify
import re, logging
import dns.resolver

logging.basicConfig(level=logging.INFO)
app = Flask(__name__)

INTENT_KEYWORDS = {
    "urgent_payment": [r"urgent payment", r"wire transfer", r"pay now", r"send payment", r"immediately transfer"],
    "password_reset": [r"reset your password", r"password reset", r"change your password"],
    "verify_identity": [r"verify your account", r"confirm your identity", r"confirm account", r"confirm details"],
    "invoice_request": [r"invoice attached", r"please find attached invoice", r"overdue invoice", r"outstanding invoice"],
}

def detect_intent(subject, body):
    text = (subject + " " + body).lower()
    findings = []
    score = 0
    for intent, patterns in INTENT_KEYWORDS.items():
        for p in patterns:
            if re.search(p, text):
                findings.append(intent)
                if intent == "urgent_payment": score += 50
                elif intent == "password_reset": score += 40
                elif intent == "invoice_request": score += 30
                else: score += 20
                break
    return findings, score

def dns_txt_lookup(domain):
    try:
        answers = dns.resolver.resolve(domain, 'TXT', lifetime=5)
        return " ".join([r.to_text().strip('"') for r in answers])
    except Exception as e:
        logging.debug("dns lookup failed for %s: %s", domain, e)
        return ""

def check_spf(domain):
    txt = dns_txt_lookup(domain)
    return ("v=spf1" in txt.lower()), txt

def check_dmarc(domain):
    dname = "_dmarc." + domain
    txt = dns_txt_lookup(dname)
    return (txt != ""), txt

def parse_from_header(from_header):
    m = re.search(r'@([A-Za-z0-9.-]+)', from_header)
    return m.group(1).lower() if m else None

def detect_urls(text):
    return re.findall(r'https?://[^\s)>\'"]+', text)

@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    subject = request.form.get('subject', '') or ''
    body = request.form.get('body', '') or ''
    from_header = request.form.get('from', '') or ''

    # raw detection
    intents, intent_score = detect_intent(subject, body)         # raw intent score (unbounded)
    domain = parse_from_header(from_header) or "unknown"

    spf_ok, spf_txt = (False, "")
    dmarc_present, dmarc_txt = (False, "")

    if domain != "unknown":
        spf_ok, spf_txt = check_spf(domain)
        dmarc_present, dmarc_txt = check_dmarc(domain)

    sender_score = 0
    sender_notes = []
    if not spf_ok:
        sender_score += 15
        sender_notes.append("SPF not found or not explicit")
    else:
        sender_notes.append("SPF present")

    if not dmarc_present:
        sender_score += 6
        sender_notes.append("DMARC not present")
    else:
        sender_notes.append("DMARC present")

    # link / other checks
    urls = detect_urls(body)
    link_risk = 0
    suspicious_links = []
    for u in urls:
        m = re.search(r'https?://([^/]+)', u)
        if m:
            link_domain = m.group(1).lower()
            if domain != "unknown" and domain not in link_domain:
                link_risk += 5
                suspicious_links.append({"url": u, "domain": link_domain})

    other_score = link_risk
    if re.search(r'attachment|attached', body, re.I):
        other_score += 3

    # ---------------- NEW SCORING (capped contributions, with breakdown) ----------------
    # Cap per-section maximums (keeps final score in 0..100 and readable)
    MAX_INTENT = 60     # max contribution from detected intents
    MAX_SENDER = 30     # max contribution from sender checks
    MAX_OTHER = 10      # max contribution from other signals

    # scale/cap raw values into contribution buckets
    intent_contrib = min(MAX_INTENT, intent_score)
    sender_contrib = min(MAX_SENDER, sender_score)
    other_contrib  = min(MAX_OTHER, other_score)

    raw_total = intent_score + sender_score + other_score         # raw un-capped risk (for debugging/graders)
    total_risk = intent_contrib + sender_contrib + other_contrib
    total_risk = min(100, total_risk)                             # ensure not above 100

    safety_score = max(0, 100 - total_risk)                       # final score 0..100

    # category mapping
    if safety_score <= 40:
        category = "HIGH RISK"
    elif safety_score <= 70:
        category = "SUSPICIOUS"
    else:
        category = "LOW RISK"
    # -------------------------------------------------------------------------

    result = {
        "from_header": from_header,
        "parsed_from_domain": domain,
        "subject": subject,
        "intents": intents,
        "intent_score_raw": intent_score,      # raw un-capped intent score
        "intent_contrib": intent_contrib,      # capped contribution used in final score
        "sender_notes": sender_notes,
        "sender_score_raw": sender_score,
        "sender_contrib": sender_contrib,
        "other_score_raw": other_score,
        "other_contrib": other_contrib,
        "raw_total": raw_total,
        "total_risk": total_risk,
        "safety_score": safety_score,
        "category": category,
        "spf_txt": spf_txt,
        "dmarc_txt": dmarc_txt,
        "detected_urls": urls,
        "suspicious_links": suspicious_links
    }
    return jsonify(result)

if __name__ == "__main__":
    # keep debug off for presentation; change host if you need network access
    app.run(host="0.0.0.0", port=5000, debug=False)
