# How this came about

## Who we are

AETERNAE AI RESEARCH LLC (Aeternae Research) is an independent, family-led research company in Detroit, Michigan, founded in 2026. Ashley Perez is its Chief Executive Officer,
Joshua Ragland its Director of Technology and R&D. We work on defensive security, on how AI models can be made to do dependable work, and, as the long-term reason for all of it, on
assistive technology: learning tools, prosthetics and mobility.

What we collect for defenders is on [aeternaeresearch.com](https://aeternaeresearch.com): threat intelligence, a catalogue of vulnerabilities and malware, a directory of tools. That is
information. This app is about the next step: what somebody does with it on a Monday morning, in front of his own logs.

## The problem

Good detection rules are free. Sigma, Splunk Security Content, Hayabusa and others publish thousands of them. What small teams lack is everything between a rule and a working desk:

* fitting a rule's field names to the logs they really have;
* knowing which of the thousands can work on their Splunk at all, and what the others are waiting for;
* running them without drowning the machine, or the licence;
* a queue in which every hit has its evidence, an owner and an end;
* tuning that can be taken back, and a ticket when somebody else has to act.

Large organisations buy that or hire people to build it. Small ones install a set of rules and get nothing, or a flood. We think that is one of the plain problems of this industry, and
this is a possible fix: the whole path, inside the Splunk they already own, free, with the source open. Whether it is a good fix, other people's Splunks have to show. Ours alone cannot.

## How it was made

With AI, a lot of it, and we would rather say so than have it guessed.

1. **Collecting.** Swarms of agents, Mythos 5.2 and ChatGPT's Astra, gathered the information: rule sets and their licences, vendors' field names, the documentation of Splunk and of
   the ticket systems, attack data to test with.
2. **Planning.** Opus 5.5 turned that into build orders: what to build, in which order, what must not break, how to tell that it works.
3. **Building in phases.** One build order after the other: detections and their mapping, the queue, investigation, tuning, tickets, the AI assistant, clients, the optimizer, packs. A phase
   was finished when its tests passed and the pages had been tried on a real Splunk.
4. **Doubting it.** Other agents hunted for faults in the finished code, and yet others were told to refute what the first had found: in one round 45 and 111 of them. Then the findings were checked
   against the code. About one in four of the "confirmed" ones we looked at was wrong. So the rule here is: a finding counts when somebody has reproduced it, not when a model is sure of it.

Our own 446 detections each have test events, every search in the app has been read by Splunk's own parser, and the test suite runs with every change. That is worth something, and it is not the
same as years of use by many people.

## What it has run on

**One Splunk Enterprise 9.0.0 on Windows, up to build 180, and since build 183 a Splunk Enterprise 10.9.0.3 on Linux, a test copy that has held public practice data since build 190. No build after 180 was run on 9.0.0 or in a Splunk on Windows.** What was tested on the newest build and what was not: [release notes](RELEASE-NOTES.md). If you use this, on any version, please
[open an issue](https://github.com/Aeternae-Ai/aeternae-soc/issues/new/choose) as soon as something is off, and also when it simply works. That is how the next version gets better.

## The sensor: a product of its own, not in here

The Community Edition reads logs that are already in your Splunk. We are also building an endpoint sensor of our own, for Linux and Windows. To be clear about it:

* It is **not part of this repository, it is not open source, and it will not be**. It will be a commercial product.
* It is **not ready to be integrated yet**. Still being worked on: licence keys, which we will issue by hand; Microsoft code-signing certificates; protection against tampering and cracking.
* **Trial runs will come soon.** If you are interested, [join the waiting list](https://aeternaeresearch.com/soc/waitlist) on our website, or write to **director@aeternaeresearch.com**.

Nothing in the Community Edition depends on it or is held back for it.
