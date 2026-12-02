## **Project Definition**

The following is kind of the equivalent to an informal SRS for SWAV.

### *Detection Engine*

SWAV is set to implement a total of 6 different detection mechanisms (4 static, 2 dynamic). Each of these mechanisms return a single binary classification possibility each which is aggregated over-time. As soon as the risk score exceeds a certain threshold, the pipeline exits early with a DENY verdict; otherwise the executable is allowed to run.

* Static Detection Mechanisms  
  * Full Signature Match  
  * YARA-based Pattern Matching  
  * Fuzzy Hashing and *ssdeep*  
  * PE-feature based ML classifier trained on EMBER  
* Dynamic Detection Mechanisms  
  * Behavioral Detection  
    * Ingestion:	Sysmon  
    * Analysis:	Hayabusa to match alerts with the Sigma Ruleset  
    * Verdict:	%age of Events Matched by at least One Rule \> thresh  
  * Memory Forensics  
    * Ingestion: 	WinPmem, a Signed Driver for memory dump collection  
    * Analysis:	Volatility  
    * Verdict:	windows.malfind and windows.yarascan  
    * I note that there’s some redundancy and yarascan might better be ran based on Entropy based conditions, but that’s a bit more work than its worth  
* Dynamic Analysis Protocol  
  * Sandbox Setup  
    * SandboxInitService builds the VM config  
    * Necessary libraries and drivers installed onto the *wsb*  
    * Run SWAV Runtime  
    * This will establish a TCP connection, download relevant sample \+ data files  
    * Once this is done SWAV Runtime loads the process and starts analysis  
  * SWAV runtime runs with two worker threads and one alert aggregator  
    * Master Thread  
      * Collects alerts from worker threads  
      * Sends verdicts to host over TCP  
    * Worker Threads  
      * Behavior and Memory Analysis Threads  
      * Watch, Decide, Report Loop  
  * Both of these run on fixed interleaving intervals in a sandbox to avoid competition  
    * Mem: 	\[0, 30, 60, 90, …\]  
    * Beh:	\[15, 45, 75, 105, …\]  
  * As the host receives the binary probabilities reported from the SWAV Runtime at each jump; the host updates the reduced behavior and memory suspicion scores  
  * There may be an early exit from the container if the suspicion score rises above a threshold  
  * Sandbox termination is the host’s responsibility in either case

### *Evaluation Methodology*

* A curated set of executable files – probably gonna be using GenAI for this part  
* Negative Samples  
  * Easy Negatives  
    * Any old random executable files  
  * Hard Negatives  
    * Compiled C creating powershell processes and running scripts  
    * These are to exhibit sus patterns without actually being harmful  
    * Like deleting and modifying files, attempting to send copies over the internet  
* Positive Samples  
  * EICAR Test File Variants append-injected into the negative samples  
  * Actual custom written ransomware (restricted to dummy files in a hardcoded directory)  
  * Injecting other executables with EICAR (restricted the same way)  
  * A custom written packer of one of the other positive samples defined in this list

### *Entry Point*

* A data-driven pipeline orchestrator that uses the *Core Library* to allow for valuation  
* Reads off of an XML file to dynamically determine the order and role of each service provided by the Core Library  
* Only job is to evaluate on the given corpus and print a nice log of the experiment

## **Design Notes**

### *On Sandboxing*

* Realistically we only had the following three options to choose from  
  * Containers  
    * Process Isolation  
    * Separate Filesystem  
    * Kernel Shared with Host, so less secure  
  * Hyper-V  
    * Complete Guest OS with its own kernel  
    * Virtual Hardware, Disk and Memory  
    * Potentially too fat for my needs  
  * Windows Sandbox (wsb)  
    * A managed Hyper-V wrapper  
    * All the security benefits of Hyper-V  
    * Disposable VMs \- no repeated snapshots and restorations required  
    * Good CLI and Configurability  
* wsb is the obvious winner here so that's why we’re using it here

### *Architecture*

The solution is intended to have the following three C\# projects having the following classes and interfaces

* Core Library  
  * Services  
    * StaticDetectorService		Owns and Orchestrates all on-host Detectors  
    * SandboxInitService		Creates and Initializes wsb Environment  
    * SandboxCommService	Establishes and Manages TCP Connection; offers Send, Rcv  
    * SandboxDetectorService	Owns and Orchestrates all dynamic Detectors (wsb-side logic)  
    * DynamicDetectorService	Manages the wsb VM and aggregates results (host-side logic)  
    * GeneratorService		Generates Required Executables and Dummy Files  
    * EvaluatorService		Calculates Performance Metrics  
  * ServiceFactory  
    * Each of these Services are built based on an XML file’s configurations  
    * Service Build(File) is the only responsibility  
    * Basically a Constructor Injection pattern for the Services’ Dependencies  
    * One Implementation per Service obv  
* SWAV Host  
  * The orchestrator class and the main entry point  
  * Basically the main program  
  * Uses basically every service except for SandboxDetectorService  
* SWAV Runtime  
  * The orchestrator to run during dynamic analysis from inside the sandbox  
  * Only really concerned with SandboxDetectorService and SandboxCommService

