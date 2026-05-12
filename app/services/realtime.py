from app.services.correlation import correlate_and_score
from app.services.alerting import send_alert
from app.services.blocklist import block_ip

RISK_THRESHOLD = 60


def process_realtime():
    risks = correlate_and_score()

    for r in risks:
        if r["risk_score"] >= RISK_THRESHOLD:
            send_alert(r)

            # smarter decision: only block high confidence attacks
            if r["risk_score"] >= 80:
                block_ip(r["ip"])