def send_alert(alert):
    print("\n🚨 SECURITY ALERT 🚨")
    print(f"IP: {alert['ip']}")
    print(f"Risk Score: {alert['risk_score']}")
    print("Reasons:")
    for r in alert["reasons"]:
        print(f"- {r}")
    print("\n")