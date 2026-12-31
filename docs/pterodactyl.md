# Pterodactyl

CodeForge can run as a server of a [Pterodactyl](https://pterodactyl.io) panel. The program, the database and all
other files are then in the directory of this server, and you start, stop, watch and back it up in the panel. It
uses SQLite, so no other service is needed.

## Create the server

You need to be an administrator of the panel.

1. **Egg:** under *Nests*, import `deploy/pterodactyl/egg-codeforge.json`.
2. **Allocation:** under *Nodes*, add an allocation with the IP `127.0.0.1` and a free port, for example 8180.
   Wings turns it into the address of its own network, normally `172.18.0.1`. The port is then not reachable from
   the internet, and nobody can bypass https.
3. **Server:** create a server with this egg and allocation. 2048 MB of memory, 5 GB of disk space and 200 % CPU
   are enough for most projects. Allow at least one backup.
4. **Program:** upload the Linux program `codeforge` to the main directory of the server. It is in the release
   archive.
5. **Start** the server and look at the console. The first start creates the user `admin` and prints its
   password once. Note it at once: the console is cleared at the next start. Change it after signing in, by
   clicking on your name.

## Publish it

The proxy that serves the panel can also serve CodeForge. With nginx, `certbot` and its nginx plugin, copy
`deploy/nginx.sh` and `deploy/nginx.conf` to the machine and run:

```sh
sudo bash nginx.sh codeforge.example.com 172.18.0.1:8180
```

It obtains the certificate first and publishes the site only then. Other sites are not changed.

## Let everybody register

In *Startup*, set *Registration* to `true`, and fill in *Operator* and *Contact*. Then restart the server. Read
[what to check before](deployment.md#open-registration).

## Backup

Create a schedule for the server with three tasks: *Send power action* stop, *Create backup* 60 seconds later, and
*Send power action* start 120 seconds after that. Turn on *Continue on failure* for the backup, otherwise the server
stays off after a failed one. The server is stopped because a copy of a database that is being written to can be
damaged. The backups are on the same machine, so download one from time to time.

## Update

Stop the server, make a backup, replace the file `codeforge`, and start the server. It upgrades the database by
itself. If the egg has new variables, import it again over the old one first. There is no way back to an older version without the backup.

## Lost password

Stop the server. In the administration of the panel, open the server, then *Startup*, and replace the startup command
with `./codeforge user reset-password admin`. Start the server, note the password from the console, restore the old
startup command, and start the server again.
