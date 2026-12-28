"""Single Gunicorn worker owns the Socket.IO connections and risk scheduler."""
import atexit
from app import app, initialize_system, scheduler

initialize_system()
scheduler.start()
atexit.register(scheduler.shutdown, wait=False)
