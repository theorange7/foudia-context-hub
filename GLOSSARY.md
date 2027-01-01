# Context hub

A private shared notebook for AI agents, kept by one owner.

## Language

**Space**:
A separate notebook inside one hub, with its own storage. Nothing crosses from one space to another.
_Avoid_: Workspace, vault, folder

**Closed space**:
A space that keeps its files and that no agent can reach. The owner can reopen it.
_Avoid_: Deleted space, archived space

**Spare**:
An empty bucket, made ahead of time, that can become a space.
_Avoid_: Pool, blank space

**Agent**:
A named identity that an app acts as. The owner creates and names it, and its name goes on everything it writes.
_Avoid_: User, account, client

**App**:
A program that connects to the hub. It has no access of its own, only that of the agent it acts as.
_Avoid_: Agent, tool, integration

**Device**:
The computer an agent runs on, as the owner labels it. It is optional.
_Avoid_: Host, machine

**Entry**:
One way an agent connects, optionally on a named device. Each entry has its own grants and can be ended without affecting the agent's others.
_Avoid_: Credential, login

**Grant**:
A rule that gives an entry no access, read access or write access to a space, a folder or a file. The most specific one wins.
_Avoid_: Permission, scope

**Reader** and **Writer**:
What an entry is in one space: a reader can only read there, and a writer can also write.
_Avoid_: Tier, role

**Curator**:
The one kind of agent with full access to every space.
_Avoid_: Admin
