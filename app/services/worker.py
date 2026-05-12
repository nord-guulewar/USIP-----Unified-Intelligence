import time
from app.services.queue import pop_log
from app.db.logs import insert_log
from app.services.realtime import process_realtime
from app.services.logger import log_event


def start_worker():
    log_event("Worker started")

    while True:
        try:
            log = pop_log()

            if log:
                log_event(f"Processing log: {log['ip']}")

                insert_log(
                    log["ip"],
                    log["endpoint"],
                    log["status_code"]
                )

                process_realtime()

            time.sleep(1)

        except Exception as e:
            log_event(f"Worker error: {str(e)}")
            time.sleep(2)
