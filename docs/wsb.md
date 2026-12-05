# Windows Sandbox (WSB) — setup & SWAV integration

This is the host environment for SWAV's **dynamic** stage. A sample that survived the static pipeline (an unresolved prior, e.g. the inert-vs-malicious packer twins) is executed inside a disposable VM where the Behavior and Memory detectors watch it run. This doc covers getting Windows Sandbox working on a dev box and the knobs SWAV will drive.

> **Why Windows Sandbox and not a container / full Hyper-V VM?** It's a managed Hyper-V wrapper: full kernel isolation (unlike containers, which share the host kernel) but **disposable** — every launch is a clean Windows image that is destroyed on close, so there are no snapshots to manage. See [IS Project Notes.md](<IS Project Notes.md>) §On Sandboxing.

---

## 1. Prerequisites

| Requirement | Why | This machine |
|---|---|---|
| Windows **Pro / Enterprise / Education** (10 1903+ or 11) | Home can't run WSB | ✅ Professional, build 10.0.26300 |
| **Virtualization enabled** in BIOS/UEFI | WSB is Hyper-V–based | ✅ `HypervisorPresent = True` |
| ≥ 4 GB RAM (8 GB+ recommended), 2+ cores | the VM needs headroom | ✅ 16 GB / 12 logical cores |
| Admin rights (one-time, to enable the feature) | installs an OS optional feature | — |

If this box is **itself a VM**, you need **nested virtualization** enabled on the outer hypervisor, or WSB won't start.

---

## 2. Enable the feature (admin, one-time, needs reboot)

**Current state:** `WindowsSandbox.exe` is absent → not yet enabled.

### Option A — PowerShell (recommended)
Run in an **elevated** PowerShell:
```powershell
Enable-WindowsOptionalFeature -Online -FeatureName "Containers-DisposableClientVM" -All
```
Then **reboot**.

### Option B — DISM
```powershell
dism /online /Enable-Feature /FeatureName:"Containers-DisposableClientVM" /All
```

### Option C — GUI
`Turn Windows features on or off` → tick **Windows Sandbox** → OK → reboot.

### Verify (after reboot)
```powershell
Get-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM   # State should be: Enabled
Test-Path "$env:windir\System32\WindowsSandbox.exe"                            # should be: True
```
Launch a bare sandbox to confirm it boots: run **Windows Sandbox** from the Start menu (or `WindowsSandbox.exe`). You get a clean Windows desktop in a window; close it and everything is discarded.

### Undo (if ever needed)
```powershell
Disable-WindowsOptionalFeature -Online -FeatureName "Containers-DisposableClientVM"   # elevated; reboot after
```

---

## 3. The `.wsb` configuration format

A `.wsb` file is XML that WSB reads on launch. Double-clicking one, or `WindowsSandbox.exe path\to\config.wsb`, starts a sandbox configured by it. The knobs SWAV cares about:

```xml
<Configuration>
  <VGpu>Disable</VGpu>                    <!-- no GPU passthrough; smaller attack surface -->
  <Networking>Enable</Networking>         <!-- REQUIRED: the host<->sandbox TCP channel -->
  <MemoryInMB>4096</MemoryInMB>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <ProtectedClient>Enable</ProtectedClient>        <!-- hardened RDP client to the VM -->
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <PrinterRedirection>Disable</PrinterRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>C:\path\on\host</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\swav</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c "C:\Users\WDAGUtilityAccount\Desktop\swav\boot.cmd"</Command>
  </LogonCommand>
</Configuration>
```

Key facts that shape the code:
- **The sandbox user is always `WDAGUtilityAccount`**, desktop at `C:\Users\WDAGUtilityAccount\Desktop`. Mapped folders conventionally land there.
- **`LogonCommand` runs exactly one command** after boot. To do anything real (set up tools, launch the runtime) it must point at a script in a mapped folder, not a sequence of inline commands.
- **Mapped folders**: `ReadOnly=true` is safest for anything the sample shouldn't tamper with (the runtime binaries, tools). The malware never touches the host FS — only the throwaway VM.
- Everything is **wiped on close**. There is no persistence between runs, by design.

---

## 4. Smoke test

Save this as `smoke.wsb` (edit `HostFolder` to any existing folder) and double-click it. It should boot, pop a Notepad with the mapped file list, proving mapping + logon work:

```xml
<Configuration>
  <Networking>Enable</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>C:\Windows\Temp</HostFolder>
      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\mapped</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c "dir C:\Users\WDAGUtilityAccount\Desktop\mapped > C:\Users\WDAGUtilityAccount\Desktop\mapped.txt &amp; notepad C:\Users\WDAGUtilityAccount\Desktop\mapped.txt"</Command>
  </LogonCommand>
</Configuration>
```

(`&amp;` is the XML escape for `&` — chaining two commands.)

---

## 5. How SWAV will drive it (the dynamic protocol)

This is the target `SandboxInitService` builds toward (see [IS Project Notes.md](<IS Project Notes.md>) §Dynamic Analysis Protocol). Nothing here is implemented yet — it's the contract the `.wsb` format has to satisfy.

```
Host (SWAV.Host)                         Sandbox (disposable VM)
──────────────────                       ───────────────────────
1. SandboxInitService writes a .wsb:
     - maps SWAV.Runtime (read-only)
     - maps/stages the analysis tools
     - LogonCommand -> boot.cmd
     - Networking=Enable
2. launches WindowsSandbox.exe <file>  ─▶  boots clean Windows image
                                           runs boot.cmd -> starts SWAV.Runtime
3. host listens on TCP  ◀───────────────  SWAV.Runtime connects back over TCP
4. host sends sample + data files      ─▶  runtime receives, drops them in-VM
                                           runtime launches the sample process
                                           Behavior + Memory detectors watch it
5. host receives streamed verdicts  ◀───   (interleaved: Mem @ 0/30/60s, Beh @ 15/45/75s)
   updates reduced suspicion scores
6. early-exit if score > threshold
7. host terminates the sandbox (always)    VM + everything in it is destroyed
```

### Two constraints this creates (worth deciding early)

**a) The sandbox image is vanilla Windows — nothing is pre-installed.** No .NET runtime, no Sysmon, no WinPmem, no Volatility, no Hayabusa. So either:
- **publish `SWAV.Runtime` self-contained** (`dotnet publish -r win-x64 --self-contained`) so it runs with zero install, and map that folder in; and
- stage the analysis tools (Sysmon, WinPmem driver, Volatility, Hayabusa) via a mapped folder or download them in `boot.cmd` / over the TCP channel.

Self-contained runtime is the clean path — it removes the "install .NET in a throwaway VM every run" cost.

**b) Networking is NAT, so `localhost` in the guest is NOT the host.** With `Networking=Enable` the sandbox sits behind a Hyper-V NAT network (DNS suffix `mshome.net`) and gets its own address. The guest reaches the host at its **Default Gateway**, not `127.0.0.1`.

Confirmed empirically (2026-12-05, via the §4 smoke test): guest `172.18.198.248/20`, gateway `172.18.192.1`. Two consequences that fix the design:
- **The guest connects to its own default gateway — that's always the host.** `SWAV.Runtime` reads its default gateway at startup and dials `gateway:<port>`. Do **not** hardcode or config-pass a host IP: the NAT subnet is assigned dynamically by Hyper-V and **changes across reboots**, but the gateway is always the host regardless.
- **The host can't read its NAT IP statically before launch** — no `vEthernet`/Default Switch adapter exists on the host while no sandbox is running (WSB brings its adapter up only during a live sandbox). So the host simply listens on `0.0.0.0:<port>` and adds a Windows Firewall inbound rule for the NAT subnet; it never needs to know its own NAT address.

---

## 6. Gotchas

- **Enabling needs a reboot** — the feature isn't usable until you restart.
- **Hyper-V / VBS conflicts**: WSB needs the Hyper-V platform. If a third-party hypervisor (VirtualBox/VMware in non-Hyper-V mode) or a VBS policy interferes, WSB may fail to start.
- **One sandbox at a time** per launch; parallel sandboxes are not a WSB feature — the corpus is analysed serially (fits the sync static stage).
- **Cold-start cost**: booting the VM takes seconds, so dynamic analysis only runs on the *deferred* samples the static stage couldn't resolve, not the whole corpus.
- **Tool signing**: WinPmem needs its signed driver; loading unsigned drivers in the guest may require test-signing or a signed build.
