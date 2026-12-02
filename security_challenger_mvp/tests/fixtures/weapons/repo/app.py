token = "ghp_A7xK2mQ9pL4wZ8nV3bN6cR1tY5uE0oI9sD2fG4hJ"
import pickle
import subprocess
def run_job(cmd, blob):
    subprocess.run(cmd, shell=True)
    return pickle.loads(blob)
