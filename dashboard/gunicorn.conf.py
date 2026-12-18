bind = "127.0.0.1:8050"
# The background collector and manual refresh share state within one worker.
workers = 1
threads = 8
errorlog = "-"


def post_worker_init(worker):
    from app import initialize

    initialize()
