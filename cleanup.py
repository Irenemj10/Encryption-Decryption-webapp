
import os, time

def cleanup_files(folder="uploads", age=300):
    now = time.time()
    for file in os.listdir(folder):
        path = os.path.join(folder, file)
        if os.path.isfile(path) and os.stat(path).st_mtime < now - age:
            os.remove(path)


