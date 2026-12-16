# Pitch video, under 3 minutes

Record the page at 1280 × 800 with the simulation not yet run. About 330 words, so 2:20 at a calm pace.

| Time | On screen | Say |
|---|---|---|
| 0:00 | Top of the page | Solana is getting a post-quantum upgrade. It will not fix your login. When you sign in to an app with your wallet, the chain is not involved. The app's own server checks an Ed25519 signature. Break Ed25519, and anyone can sign in as you. |
| 0:20 | Scroll to "Q-Day, for one login" | Here are two logins for the same wallet: the one apps use today, and Q-Auth. This is a simulation, so no quantum computer is used. The attacker gets the key that a quantum computer would recover. The server code is real and runs in this tab. |
| 0:40 | Click Run the simulation | Today, both work. On Q-Day, the attacker forges a signature and walks straight into today's login. Q-Auth refuses, because the attacker's post-quantum key is not under the owner's registered root. |
| 1:00 | Point at "Owner signs in" in the third group | Then the app stops trusting Ed25519. With today's login, the real owner is locked out. With Q-Auth, they just sign in. |
| 1:12 | Point at the last row | One honest limit: register before Q-Day. A wallet that never registered is open to whoever gets there first. |
| 1:22 | Devnet section, connect a wallet | Where does the root live? In the PQ Key Registry that Solana's own developers are building. I connect a normal browser wallet, make post-quantum keys and save the recovery code. |
| 1:42 | Register, approve in the wallet | One transaction registers the root on devnet. |
| 1:52 | Sign in, show the wallet's message | Now I sign in. The wallet shows a readable message. The post-quantum key signs the same challenge. The server reads my root from Solana and checks both. |
| 2:08 | "Add it to an app" | For a developer it is one handler: a request in, a response out. A full check takes about one millisecond, plus reading the root. |
| 2:18 | Repo README, "Does it match the registry?" | Our keys match the registry's Rust code, including all one hundred Falcon vectors, and our tests attack the registry's own program with forged signatures. |
| 2:32 | Top of the page | It is experimental and unaudited. But every Solana app with a wallet login will need this, and they can start now. Syra Q-Auth. |

Before you record, blur or avoid showing the recovery code.
