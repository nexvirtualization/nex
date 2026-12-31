# Nex

Nex is an open source virtualization platform built on Debian, KVM/QEMU and libvirt.

It's a fresh take on virtualization: a modern interface on top of standard, well-supported protocols
and libraries.

- **Nex Core** installs on your servers. It runs your virtual machines, storage, networks, backups and
  Docker apps.
- **Nex Controller** is the web console. Use it to manage one host or many from your browser. Your
  virtual machines keep running if it goes offline.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/workloads-dark.png">
  <img src="docs/images/workloads-light.png" alt="Nex Controller listing virtual machines and apps on each host">
</picture>

Nex is pre-release software. Try it on hardware you can afford to wipe, and keep separate backups of
anything you care about.

## Install

You need a 64-bit Intel or AMD server with virtualization turned on, 4 GB of memory and a disk of at least 24 GiB.
To deploy Nex Controller on the same server with the default settings, you need 6 GiB of available memory
and 36 GiB of free storage after installation. These figures include 2 GiB of memory and 4 GiB of storage
reserved for the host.

1. Download the installer from [nexvirtualization.com](https://nexvirtualization.com) and
   install it on a server. It erases the disks you select.
2. Open `https://YOUR-HOST:9443` and choose **Deploy Controller**.
3. Sign in to Nex Controller and create your first virtual machine.

To run Nex Controller on a separate Linux machine instead:

```sh
sudo bash -c "$(curl -fsSL https://nexvirtualization.com/downloads/install-controller.sh)"
```

## Contributing

Bug reports, ideas and pull requests are welcome. Pull requests go to the `dev` branch. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the rules and how to build Nex, and the [changelog](CHANGELOG.md) for
what is new.

## License

Nex code is licensed under [AGPL-3.0-only](LICENSE). Third-party software keeps its own licenses. The Nex
names and artwork have separate terms: see [NOTICE](NOTICE) and [ARTWORK-LICENSE.md](ARTWORK-LICENSE.md).
