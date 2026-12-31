# Deployment

This guide sets up a public CodeForge server with Docker Compose: the server, PostgreSQL, and
[Caddy](https://caddyserver.com) as proxy, which obtains the certificate for https by itself.

You need a Linux server on x86-64 with 2 GB of memory or more, a recent Docker with the Compose plugin, and a
domain name that points to the server. Only the ports 80 and 443 have to be reachable. Building the image needs
about 4 GB of memory and 10 GB of disk space. If the server has less, build it elsewhere and copy it with
`docker save` and `docker load`.

If you use a Pterodactyl panel, CodeForge can [run as one of its servers](pterodactyl.md) instead.

## First start

```sh
sudo git clone https://github.com/Ztxkk/CodeForge /opt/codeforge
sudo bash /opt/codeforge/deploy/setup.sh codeforge.example.com
```

The script writes `deploy/.env` with your domain and a random database password, builds the image, creates the
user `admin`, and starts everything. It prints the password of `admin` once. Sign in and change it by clicking
on your name. If port 8080 is in use on the server, add another one: `setup.sh codeforge.example.com 8180`.

Check that it works:

```sh
curl https://<your domain>/api/v1/health
docker compose logs --follow codeforge
```

### If the ports 80 and 443 are already in use

Then the script does not start Caddy. If nginx uses these ports, let another script add a site to it. It needs
`certbot` with its nginx plugin:

```sh
sudo bash /opt/codeforge/deploy/nginx.sh
```

It obtains the certificate first and publishes the site only then. Other sites are not changed, and if nginx
does not accept the new site, it is removed again.

## Who can see what

- Without an account, visitors see the projects marked as *public*, with their source code if it was uploaded
  or cloned, and the rules.
- Members have registered themselves. They see public projects and their own ones, and can have 10 projects.
  The server limits the size, time and number of their analyses, because they are strangers.
- Viewers see all projects, also those of members. This role is for your team.
- Administrators can do everything.

## Open registration

By default, only administrators add users. To let everybody create an account, set these three variables, in
`deploy/.env` or in the environment of the server, and restart it:

```sh
CODEFORGE_REGISTRATION=true
CODEFORGE_OPERATOR="Your name"
CODEFORGE_CONTACT=you@example.com
```

The privacy policy (`/privacy`) and the terms (`/terms`) show the operator and the contact. Their text describes what
CodeForge stores and does. Check that it fits your server before you open it: the hosting company, how long your
log files and backups are kept (the text says at most 30 days), and what the law of your country asks for, for
example a full name and postal address. The text is not legal advice.

Under *Administration*, search for a user by name, email, id or IP address. You can edit, sign out and block the user,
set a new password, block an IP address, and delete all data of a person who asks for it. The server erases IP
addresses of users after 30 days and ends blocks of IP addresses after a year.

CodeForge does not send emails. It cannot verify addresses, and users who have lost their password have to contact you.

## Updates

```sh
sudo git -C /opt/codeforge pull
sudo bash /opt/codeforge/deploy/setup.sh
```

The server upgrades its database when it starts. Make a backup first: there is no way back to an older version.

## Backup

Every night at 3:30, `/etc/cron.d/codeforge` runs `backup.sh`. It writes a compressed copy of the database to
`deploy/backups` and deletes copies older than 14 days.

Copy the backups to another machine as well. To restore one into an empty database:

```sh
docker compose stop codeforge
gunzip --stdout backups/codeforge-20261231-033000.sql.gz | docker compose exec -T database psql --username codeforge codeforge
docker compose start codeforge
```

The volume `work` only contains caches and working copies.

## Resources

Analyses run one after the other, so that several users cannot exhaust the server. `CODEFORGE_THREADS` and
`CODEFORGE_MEMORY` in `.env` limit them. A project with 250,000 lines needs about 150 MB of memory for its
analysis; the default limit is 2 GB.

For every project, findings and files are kept for the 10 latest analyses, the figures for the latest 500, and
the source code for the latest one.

## Without containers

Install the [program](installation.md) as `/usr/local/bin/codeforge`, git, and a proxy with https. Then:

```sh
sudo useradd --system --home-dir /var/lib/codeforge codeforge
sudo install -d -o codeforge -g codeforge -m 750 /var/lib/codeforge
sudo -u codeforge codeforge user add admin --role admin --data /var/lib/codeforge
sudo cp deploy/codeforge.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now codeforge
```

The server then listens on `127.0.0.1:8080` and stores its data in an SQLite file, which is enough for a small
team. For PostgreSQL, put `CODEFORGE_DATABASE=postgres://…` into `/etc/codeforge.env`, readable by root only,
and pass the same variable to `codeforge user`. The proxy has to pass on the header `Host` and set
`X-Forwarded-For`.

## Settings

| Variable | Option | |
|---|---|---|
| `CODEFORGE_LISTEN` | `--listen` | Address and port, `127.0.0.1:8080` by default |
| `CODEFORGE_DATABASE` | `--database` | PostgreSQL address. By default, an SQLite file in the data directory. |
| `CODEFORGE_DATA` | `--data` | Directory for working copies, caches and the SQLite file |
| `CODEFORGE_BEHIND_PROXY` | `--behind-proxy` | Take the address of clients from `X-Forwarded-For`. Only behind a proxy that sets it, because clients could fake it otherwise. |
| `CODEFORGE_INSECURE_HTTP` | `--insecure-http` | Allow sign-in without https. Only for tests. |
| `CODEFORGE_THREADS` | `--threads` | Threads per analysis |
| `CODEFORGE_REGISTRATION` | `--registration` | Everybody can create an account. Needs the next two. |
| `CODEFORGE_OPERATOR` | `--operator` | Who runs the server, for the privacy policy and the terms |
| `CODEFORGE_CONTACT` | `--contact` | Email or https address of the operator |
| `CODEFORGE_STORAGE_LIMIT_MB` | `--storage-limit-mb` | Size of the database from which on members cannot add results, 3000 by default |

## What has been tested

The server is tested with SQLite and PostgreSQL. The image and the Compose file are built and started in CI.
The Pterodactyl setup is in use on a public server, the Compose setup is not.
