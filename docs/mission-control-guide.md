# Mission Control user guide

Mission Control is a desktop app for Linux and macOS that shows a NineLives
cluster: its machines, its programs, its virtual machines, and what people asked of
it. It can also start and stop programs, and make and change virtual machines. This
guide is for someone who runs a cluster and has never opened the app.

A program is what felixd and `fx` call a workload. A few messages in the app use
that word too.

- [Install the app](#install-the-app)
- [Connect to your cluster](#connect-to-your-cluster)
- [Find your way around](#find-your-way-around)
- [See your machines](#see-your-machines)
- [See your programs](#see-your-programs)
- [Find out why a program did something](#find-out-why-a-program-did-something)
- [Start a program from the Library](#start-a-program-from-the-library)
- [Run your own module](#run-your-own-module)
- [Stop a program](#stop-a-program)
- [Use virtual machines](#use-virtual-machines)
- [See who asked for what, and export it](#see-who-asked-for-what-and-export-it)
- [When something is wrong](#when-something-is-wrong)
- [What the app cannot do yet](#what-the-app-cannot-do-yet)

## Install the app

No version has been released yet. You can take a package from a CI run or build
the app yourself.

The [mission-control-packages workflow](https://github.com/GetFelix/ninelives/actions/workflows/mission-control-packages.yml)
builds two packages and keeps each for 14 days. Sign in to GitHub, open a recent
run that passed, and download one of these from its artifacts:

| Artifact | For |
|---|---|
| `mission-control-deb` | Ubuntu 24.04, or Debian 13 and newer, on x86-64 |
| `mission-control-dmg` | macOS 13 and newer, on Apple silicon |

Each artifact is a zip file. Unpack it and open a terminal in that directory.

There is no Windows package. To build the app from source, see
[its README](../tools/mission-control/README.md).

### Linux

Check the package against its checksum, then install it:

```sh
sha256sum -c SHA256SUMS-deb
sudo apt install ./mission-control_*.deb
```

Open NineLives mission control from your applications, or run `mission-control`.
To remove it, run `sudo apt remove mission-control`.

### macOS

1. Check the disk image against its checksum:

   ```sh
   shasum -a 256 -c SHA256SUMS-dmg
   ```

2. Open the disk image and drag the app to Applications.
3. Open the app. macOS refuses the first time, because the app is not signed by a
   developer that Apple knows.
4. If the checksum was right, open System Settings, then Privacy & Security, and
   press Open Anyway beside the app's name.

macOS asks this once for each version you install.

### Update

The app does not update itself. Install the newer package over the old one. Your
connection settings stay.

## Connect to your cluster

The app opens on "Connect to a cluster". It needs the same settings as
[`fx`](components/fx.md), the command-line client.

![The Connect to a cluster screen, with empty fields for Brokers, Server name, Tenant, Namespace, Token file, CA file and Client certificate file](images/mission-control/connect.png)

| Field | What to enter | Variable |
|---|---|---|
| Brokers | The Felix brokers' addresses as `host:port`, with commas between them | `FX_BROKERS` |
| Server name | The name in the brokers' certificate | `FX_SERVER_NAME` |
| Tenant | The Felix tenant your programs belong to | `FX_TENANT` |
| Namespace (optional) | The namespace programs run in. Left empty, it is `default` | `FX_NAMESPACE` |
| Token file | The path to your own Felix token | `FX_TOKEN_FILE` |
| CA file | The path to the certificate that signed the brokers' certificate | `FX_CA_FILE` |
| Client certificate file (optional) | The path to your own certificate, if the brokers ask for one | `FX_CERT_FILE` |
| Client key file (optional) | The path to that certificate's key | `FX_KEY_FILE` |
| Timeout (optional) | How many seconds to wait for an answer, 1 to 3600. Left empty, it is 30 | `FX_TIMEOUT_SECS` |

Whoever set up the cluster's Felix brokers can give you the first four values and
the CA file. If `fx` already works on this computer, use the values you gave it. The
app fills a field in by itself when its variable is set where you start the app.

### Your token file

Ask the person who manages access to Felix on your cluster for a token. Save it in
a file of its own, and let only yourself read it:

```sh
chmod 600 ~/felix/token
```

The app refuses a token or key file that other people can read or write, or that
belongs to someone else.

A Felix token runs out, often within minutes. The app does not renew it. It reads
the file again each time it reconnects, so put a new token in the same file and the
app takes it up without a restart.

Your token decides what you can see and do. These are the Felix grants the app
uses, all in your tenant:

| To | Grants |
|---|---|
| See programs, machines, names and requests | `cache.read` and `stream.subscribe` on the namespace your programs run in and on the same namespace with `.sys` after its name |
| Start or stop a program | `stream.publish` on `sys.intake`, as well |
| Run your own module | `cache.write` on the `modules` cache, as well |
| See virtual machines, volumes and networks | `stream.subscribe` on `wl.vm-placement.out` and `wl.ipam.out`, and `cache.read` on `views`, all in the namespace `system`. For what a machine says of its virtual machines, `cache.read` on `observed` too |
| Make or change them | `stream.publish` on `sys.intake` in `system`, and a grant for each thing, such as `vm.create` on the names you may use |

When a grant is missing, the app names it.

### Check the connection

Press "Check the connection". The app connects and tries to read your programs.

- If it can, it opens on your cluster.
- If it cannot, it says "Not connected. Look at the settings marked above." The
  reason is beside the setting. See [When something is wrong](#when-something-is-wrong).

The next time you start the app, it fills in the settings that worked last, unless a
variable from the table is set, and checks them without waiting for you. To change
them later, press "Connection" in the top bar.

To look around without a cluster, press "Open the sample cluster". It shows made-up
records, says "Sample data" in the top bar, and sends nothing.

### What the app stores

After a check that passed, the app keeps the settings from the table in
`ninelives/mission-control.env`, under `~/.config` on Linux (or `$XDG_CONFIG_HOME`,
if you set it) and `~/Library/Application Support` on macOS. For the token, the
certificates and the key, it keeps the path. It never stores what is in the token
or key file.

## Find your way around

![Overview on a three-machine cluster: a sidebar with the pages and a tree of names, tiles for programs and machines, a Needs you list that says node-2 stopped reporting, and the latest requests along the bottom](images/mission-control/overview.png)

Overview is the first page. The tiles say how many programs run, how many machines
report, which program is furthest behind its input, and how many requests wait for
an answer. "Needs you" lists what a person should look at. In the picture, one of
three machines stopped reporting. When all is well it says "Nothing needs you."

The sidebar has the other pages. Below them is a tree of the cluster. The buttons
above the tree group it by Name, Machine or State. By name, machines are under
`node/` and programs are under `proc/`. Press a line to open it.

The strip along the bottom shows the latest requests: who asked for what, and
whether it was done or refused. The program that decides each request is called
admission. "Hide" folds the strip away.

### Search

Press Ctrl K, or Command K on a Mac, type a name and press Enter. You can type:

- a program, or part of its name
- a page, such as `machines`
- a machine, or part of its name
- an entry in the Library
- a path, such as `/proc/counter`
- one record of a program, such as `/proc/counter@41`, to see what caused it

If nothing matches, the app says "no match".

### LIVE and out of date

The app looks at the cluster every two seconds. "LIVE" at the top right means that
the programs, machines and requests you see are current.

"NOT LIVE" means that some of them are old, missing or still being read. If the app
loses the cluster, it keeps the last figures on screen and says how old they are:
"Out of date: these programs, machines and requests were read at" and the time, in
UTC. Do not rely on those figures until LIVE is back. The app keeps trying to
connect, so you do not have to press anything. Pressing "LIVE" or "NOT LIVE" opens
Overview, which says what is out of date.

LIVE does not cover volumes and names. If those cannot be read, their own pages say
so.

## See your machines

Open "Machines". Machines with a problem come first. The Programs column says how
many programs a machine holds and how many it takes, such as "1 of 64".

| State | What it means |
|---|---|
| reporting | It is up |
| draining | It is being emptied, and gives its programs to other machines |
| takes no work | It is up but starts no programs, because it cannot read whether it is being drained |
| stopped reporting | It was up while the app was open, and the cluster no longer hears from it. Its programs move to other machines |
| not readable | The app cannot read what the machine says about itself |

The app has no list of the machines you should have. It learns of a machine by
seeing it, so one that was already down when you opened the app is missing from the
page. One that stops reporting stays listed for an hour while the app is open.

Press a machine to see it on its own.

![The page of the machine node-1: its state, felixd version, how many programs it takes, its labels, cores and memory, and a table with the program counter](images/mission-control/machine.png)

The page shows the felixd version, how many programs the machine takes, its cores
and memory, and the programs it holds. How busy its processor, memory and disks are
is not shown, because a cluster does not keep that.

## See your programs

Open "Programs". The ones that need a person come first, and NineLives' own, marked
"system", come last.

![The Programs page: four tiles, a filter, and a table of programs with holder, epoch, state, input lag and last output. The program counter is picked and opens below the table with the buttons Stop and Why its last output](images/mission-control/programs.png)

| Column | What it says |
|---|---|
| Holder | The machine that runs the program now |
| Epoch | A number that goes up each time a machine takes the program over |
| State | Such as running, starting, waiting for a machine, or stopped. A program that failed says why |
| Input lag | How many records wait to be read. "up to 4" means 4 at most |
| Last output | The place of the last record it wrote. `@566` is record 566 |

A lag that keeps growing means that the program cannot keep up.

Press a row to open the program below the table. "Spec" shows what it reads, its
module, who owns it and its limits. "Claims" shows which machines took it, and when.
"Records" shows the last 50 records it wrote. Claims and Records are read once, when
you open the program. Press "Read its records again" for newer ones.

## Find out why a program did something

Every record a program writes can be followed back to the input that caused it. Pick
a program and press "Why its last output".

![The Why page for the record /proc/counter@566. The chain has two steps and ends at a record no program wrote. The panel beside it shows who published the record, which machine held the program, and what it read](images/mission-control/why.png)

"Chain" lists the steps, newest first. Each step is a record, and the one below it
is what the program read to make it. Press a step to see its contents, who published
it, which machine held the program at that moment, and which module ran.

"Publisher is the holder" should say "yes". If it says "no: someone else published
it", the record did not come from the machine that was running the program. Find out
who the publisher is.

The chain usually ends with "It ends at a record no program wrote.", which means the
data came from outside. A chain that stops early says "It stopped at", and the
reason. The app follows at most 32 records, for at most a minute.

To start from another record, write it in the field and press "Follow". Record 41
of the program `counter` is `/proc/counter@41`.

## Start a program from the Library

The Library has programs that need no code from you. One writes an alert when a
number goes past a limit, for example, and another removes duplicates. You fill in a
form and the cluster runs the program.

1. Open "Library" and press an entry. Its page says what it does, what it may see
   and which settings it takes. An entry whose program is not published says "Can't
   be started yet".
2. Press "Start".
3. Under "The basics", give it a name. The app shows the name the program will be
   listed under: an alert named `boiler` is listed as `boiler-alert`.
4. Choose where its records come from. "A new stream" is empty until something
   sends records to it. "A stream you have" reads every record already there,
   from the oldest that is kept.
5. Leave "Copies" at 3 unless you have a reason to change it. It is how many machines
   keep each of the program's streams. With 3, one can fail and nothing is lost.
6. Fill in the settings. The ones you may leave out are marked "(optional)".
7. Wait until "Can it start?" says "ready". "not yet" lists what has to be put right
   first.
8. Press "Start".

![The Start form for a threshold alert named boiler. Alert above is set to 80, Can it start? says ready, and a panel shows the fx command that sends the same request](images/mission-control/library-start.png)

"What will be asked for" shows the `fx` command that sends the same request. It is
useful if you want to repeat the start from a script.

When the cluster accepts, the page says "boiler is started". Press "See
boiler-alert" to open the program. With a new stream it has nothing to do until
records arrive, and whatever sends them needs the grant `stream.publish` on that
stream.

If "Can it start?" says that the cluster does not have the entry's module, the app
cannot put it there. Start the entry once from a terminal with `fx library start` and
`--module`, which uploads it.

## Run your own module

You can run a WebAssembly module that you built for felixd.

1. Open "Run". Under "Your own module", choose the module file. It is a `.wasm`
   component of at most 64 MiB.
2. Check the name. The app suggests one from the file's name. A name has the letters
   a to z, digits and `-`.
3. Under "Input streams", write what the program reads, one a line: a stream such as
   `orders`, or a program such as `/proc/counter` to read its output.
4. If the module takes settings, write them under "Module settings" as `name=value`,
   one a line. Do not put a password or key there, because anyone who may read your
   programs' specs can read it.
5. "More" has limits on memory and on the work of one call. The values already there
   are the ones `fx run` uses.
6. When "Can it run?" says "ready", press "Run".

The app stores the module on the cluster and sends one request, as you. If the
request is refused, the module stays stored but nothing runs.

"was accepted" means that the cluster agreed to run the program. It does not mean
that the program works. The app does not try your module on your computer, so a
module that rejects its settings shows as failed on the Programs page, with the
reason. Open the program and look at its state.

## Stop a program

Only a program's owner or an operator may stop it. The owner is in the program's
"Spec".

1. Open "Programs" and press the program.
2. Press "Stop".
3. Read what will happen, then press "Stop" with the program's name. "Cancel" or Esc
   goes back.

![The program boiler-alert with the question that Stop asks: its streams and records stay, the command fx stop does the same, and the buttons are Stop boiler-alert and Cancel](images/mission-control/stop.png)

The app says "is stopping" once the cluster has accepted, and the program shows as
stopped soon after. Its streams and records stay.

To start a program of your own again, use "Run" and fill in the form as you did the
first time. The program goes on from where it stopped.

A program from the Library cannot be started again from the app. The Library's form
refuses a name that is in use, "running or stopped", and Run refuses to replace the
program because it does not carry over the Library's labels. Start a new one under
another name.

NineLives' own programs have no Stop button.

## Use virtual machines

A cluster can run virtual machines once its VM programs run.
`fx cluster init --programs` starts them
([system/controllers](../system/controllers/README.md)). Until then the pages below
are empty.

- A virtual machine has processors, memory, disks and network cards.
- A volume is a disk. It stays when the virtual machine that uses it is gone,
  unless you delete it. One virtual machine can use it at a time, and both are on
  the same machine.
- A network connects virtual machines and gives them addresses.

Each has a page in the sidebar with a list. Whatever needs a person comes first, and
the Problem column says why. Press a name to open it.

The pictures in this part show example data from the sample cluster.

![Example data: the Volumes page with seven volumes and their state, size, machine, virtual machine, owner and problem](images/mission-control/volumes-example.png)

| A volume is | What it means |
|---|---|
| attached | A virtual machine uses it |
| free | No virtual machine uses it |
| not placed | No machine has been chosen to keep it yet |
| machine down | The machine with its only copy is down, so nobody can reach it until that machine is back |
| deleting | It is being deleted |
| not readable | The app cannot read its record |

| A virtual machine is | What it means |
|---|---|
| running, starting, stopping, stopped | What its machine says of it |
| being made | A machine was chosen, and its disks are not all there yet |
| waiting to start | Its machine has not started it yet |
| paused | Its machine's disk is full, or has no room for a copy |
| crashed | It ended and nobody asked it to |
| fenced | Its machine lost the right to run it |
| machine down | The machine that has its disks is down |

### Make a network

Skip this if you have a network already, or if the virtual machine needs none.

1. Open "Networks" and press "Make one".
2. Give it a name and choose the kind. "Private" is between virtual machines only.
   "LAN" is the network your machines are on, with everything else that is there. For
   a LAN, first keep the addresses free in your router, so that nothing else gets
   them.
3. Enter the range, such as `10.20.0.0/24`, and the addresses the network may hand
   out, such as `10.20.0.100-10.20.0.199`.
4. Press "Make".

### Make a virtual machine

1. Open "Virtual machines" and press "Make one".
2. Fill in the name, the vCPUs, which are the processors it sees, and the memory.
3. Under "Networks", write the names of the networks it is on.
4. The first disk is the one it boots from. Leave "A new volume" picked, enter a
   size, and an image such as `lib/debian-13`. A disk without an image is empty, so
   there is nothing to boot.
5. If the image has cloud-init, add a user and your public SSH key, so that you can
   log in. Do not enter a password or a private key: the request is kept, and people
   with access can read it.
6. Press "Make".

![Example data: the form for a virtual machine named mail-2 with 2 vCPUs and 4 GiB of memory, and beside it the fx command that does the same](images/mission-control/vm-make.png)

The panel beside the form shows the `fx` command that does the same. The cluster
chooses a machine with enough room. If none has it, the answer lists each machine and
what it lacks, and nothing is made.

"mail-2 is made" means that the cluster accepted it and chose a machine. That machine
then fills the disk and starts it, which can take a while. Open its page to see how far it is.

### Start, stop and restart

Open the virtual machine and press "Start", "Stop" or "Restart". Each shows what will
happen and asks once more.

Stop and Restart ask the system inside to shut down. If it does not within two
minutes, its power is cut, as when you pull the plug, and what it had not saved is
lost.

### Give it another disk

1. Make a volume under "Volumes", unless you have one that is free.
2. Open the virtual machine and press "Attach a volume".
3. Pick the volume. A volume that is on another machine is not in the list.
4. If the virtual machine runs, choose when it gets the volume:
   - "Attach without a restart": it runs on. Its machine gives it the volume now if
     it can. If not, it has the volume from its next start.
   - "Attach and restart": it is off for a short while. If the volume is refused, it
     is not restarted.
5. Press the button.

![Example data: the form that attaches the volume reports to the virtual machine db, with the choice to restart it](images/mission-control/vm-attach.png)

The disk is new to the system inside, so an empty one has to be formatted and mounted
there.

While "Disks" says "not handed over yet" beside a volume, the machine is still getting
it ready. If you start the virtual machine then, it starts without that disk. If the
machine cannot get it ready, the reason is at the top of the page.

"Detach a volume" takes a disk away and leaves what is on it. A virtual machine that
runs keeps the volume until it stops. The disk it boots from cannot be detached.

### When the answer is no, or does not come

- If it was refused, the page says who refused and why. When a grant is missing it is named,
  such as `vm.stop`. An operator can give it with
  [`fx grant`](components/fx.md#fx-grant-and-fx-revoke).
- If no answer came, the request may still have been carried out. Look at the page of the
  virtual machine, volume or network before you ask again.

## See who asked for what, and export it

"Activity" has three tabs. "Requests" shows the last 50 requests to start or stop
something. "Why" is described [above](#find-out-why-a-program-did-something). "Audit"
is for a longer look back.

![The Audit page: a filter, buttons for the sources, Export CSV and Export JSON Lines, two requests that were done, and a table of what was read from each source](images/mission-control/audit.png)

Audit reads the last 2,048 requests when you open it. Press "Read again" for newer
ones. Type in the filter to narrow the list to a person or an object, or tick
"Refused only".

It holds the requests to start and stop programs, and the answers. It does not hold
Felix's own audit log or the logs of the other sources named at the top of the page,
so it is not a full audit of the cluster.

"Export CSV" and "Export JSON Lines" make a file from the records you see, with the
filter applied. A panel shows how the file begins. The first lines say who took it,
when, with which filter, which records were read, and a SHA-256 of the records. An
auditor can use that to check the export against the cluster. If older records are
gone or were not read, the file says so.

"Download" saves the file in your Downloads folder, or in your home directory if you
have no such folder, and says where it is. Only you can read the file. A second
download gets a name of its own and replaces nothing.

## When something is wrong

### The app cannot connect

The reason is beside the setting it is about.

| Message | What to do |
|---|---|
| "This is required." | Fill in the field |
| "This file cannot be opened" | Check the path, and that the file is there |
| "can be read or written by others; chmod 600 it" | Run `chmod 600` on the file |
| "belongs to another user" | Make your own copy of the file, and let only yourself read it |
| "does not hold one token" | The file must hold the token and nothing else |
| "A certificate and its key go together. This one is missing." | Fill in both, or neither |
| "connecting to Felix took too long" or "no broker answered" | Check the addresses and ports, and that this computer can reach them. A VPN or firewall may be in the way |
| A message at "Server name" | Enter the name that is in the brokers' certificate. It can differ from the address |
| A message at "CA file" | The file does not hold the certificate that signed the brokers'. Ask for the right one |
| "Connected, but felixd keeps no workloads in" or "Connected, but no broker has workloads of" | Check the tenant and namespace. On a new cluster, wait a moment and check again |

### Your token is refused or has expired

"The brokers refused this token. It may have expired or been revoked, or be for
another tenant than" and your tenant's name.

Get a new token and put it in the same file. If you are on the connection screen,
press "Check the connection" again. If the app was already open on the cluster, it
picks the new token up by itself in a few seconds.

### A grant is missing

"Your token may not read programs. It needs the grant" and its name. The same
message can name machines or requests instead of programs.

Send the grant's name to the person who manages access to Felix. The rest of the
app keeps working. If you were starting or stopping something, the app may show Felix's own
words. The grant for that is `stream.publish` on `sys.intake`.

### The cluster is slow or gone

"The cluster is slow to answer." appears after ten seconds without an answer. "The
cluster could not be read within 30 seconds." comes later, with your own number if
you set a longer timeout. The figures on screen are then old.

Check that the brokers are up and that your network is. The app connects again by
itself.

### A request got no answer

"may have been asked for" or "may have been asked to stop" means that the request
may have arrived, but the answer did not. Look for it under "Activity" before you
try again.

### A request was refused

"Admission refused" is followed by the reason. Nothing was started or stopped. "only
its owner or an operator may stop it" means that you have to ask the owner, who is
named in the program's "Spec".

### The cluster is newer than the app

"This cluster runs felixd", a version, and "which is newer than this app." Some
things may not show correctly. Install a newer version of the app.

## What the app cannot do yet

- You cannot sign in with a company account. The app uses the token file only.
- It does not open the console or screen of a virtual machine.
- It does not delete a virtual machine, volume or network, make a volume bigger,
  change a virtual machine's processors or memory, or attach a network to one that
  exists. `fx vm`, `fx volume` and `fx network` do.
- It does not drain, restart, power off or remove a machine.
- It does not change a running program or its settings.
- Cluster, Capacity, Stats and Access are in the menus, but on a real cluster they
  say "Not available yet." and what they wait for.
- It shows the present. You cannot go back to an earlier moment, except record by
  record in Why.
- Audit reads one source, the requests.
- There is no package for Windows. An app built from source there shows the sample
  cluster only.
- It does not renew your token or update itself.

[`fx`](components/fx.md) does some of what the app does from a terminal. The app's
design is in [mission-control.md](components/mission-control.md).
