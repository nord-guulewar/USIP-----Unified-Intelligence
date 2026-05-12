import logging

logging.basicConfig(level=logging.INFO)

def log_event(msg):
    logging.info(f"[USIP] {msg}")