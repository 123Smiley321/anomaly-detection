import os
import subprocess
import threading
import time
from dashboard import CyberDashboard


def ensure_directories():
    os.makedirs("data", exist_ok=True)
    os.makedirs("results", exist_ok=True)


def start_zeek():
    cmd = (
        "sudo ethtool -K eth0 tx off rx off && "
        "sudo pkill zeek || true && "
        "cd /mnt/c/diploma/data && "
        "sudo /opt/zeek/bin/zeek -i eth0"
    )

    subprocess.Popen(
        ["wsl", "bash", "-c", cmd],
        creationflags=subprocess.CREATE_NO_WINDOW
    )


def main():
    ensure_directories()

    threading.Thread(
        target=start_zeek,
        daemon=True
    ).start()

    time.sleep(8)

    app = CyberDashboard()
    app.mainloop()


if __name__ == "__main__":
    main()
