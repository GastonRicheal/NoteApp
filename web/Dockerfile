FROM python:3.11-slim

# Class 12: the runtime user matches the owner of the mounted .secrets/ files
# on Linux, so the non-root app can still read its two remaining key files.
ARG NOTESAPP_UID=10001
ARG NOTESAPP_GID=10001

ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# iputils-ping so the admin "test the server" tool can actually ping a host.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# Class 12 (flaws #6 and #13): one non-root user and one folder it may write to.
# config.env and the plaintext user backup are not created at all, and the log
# is readable by its owner only (0640) inside a 0750 directory.
RUN test "$NOTESAPP_UID" -gt 0 && test "$NOTESAPP_GID" -gt 0 \
    && groupadd --gid "$NOTESAPP_GID" notesapp \
    && useradd --uid "$NOTESAPP_UID" --gid notesapp --no-create-home \
        --shell /usr/sbin/nologin notesapp \
    && chmod -R go-w /app \
    && install -d -o notesapp -g notesapp -m 0750 /var/log/notesapp \
    && install -o notesapp -g notesapp -m 0640 /dev/null /var/log/notesapp/app.log

# Everything after this line runs as notesapp, not root.
USER notesapp:notesapp

EXPOSE 5000

CMD ["sh", "-c", "python migrate_comments.py && exec python app.py"]
