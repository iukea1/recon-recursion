# Ask your results

[All features](README.md)

Ask in your own words what to fix, what changed or what to tell management. A language model on your own computer answers, and your results stay there.

![A question about what to fix first, the answer, and the three exposures it names](images/ui-ask.png)

## Set it up

1. Install [Ollama](https://ollama.com), and get a model: `ollama pull gemma3:4b` (3 GB).
2. Copy `analyst.example.yml` to `custom_bbot/.config/analyst.yml`.
3. **On Linux with Docker**, let the container reach Ollama. Run `sudo systemctl edit ollama`, add the lines below, then run `sudo systemctl restart ollama`. Docker Desktop on Mac and Windows needs nothing.

```ini
[Service]
Environment="OLLAMA_HOST=172.17.0.1"
```

This is Docker's own address on your computer. `docker network inspect bridge` shows it, if yours differs. Don't use `0.0.0.0`: then everyone on your network could use the model. After this change, put `OLLAMA_HOST=172.17.0.1` in front of your own `ollama` commands. If a firewall is on, it has to let containers reach port 11434.

## Use it

Press **Ask** at the top, or on an exposure to ask about only that one. Or use the terminal:

```bash
./bbot.sh ask mycorp "What should we do about grafana?"
./bbot.sh ask mycorp "Explain this to a manager" --issue <issue id>
```

`E21` in an answer is an exposure; click it to open it. Without a graphics card, the first answer can take a minute or more. Later ones are faster.

## Can you trust it?

Not blindly. Small models get things wrong, leave things out, and agree with whatever you suggest. So the app checks what it can:

- Under each answer, you see the exposures it names, with the priority and status from your register.
- You get a warning if the answer calls something fixed that isn't, or names a host or CVE that isn't in your results.
- If not everything fits, it says how many exposures the model read. Raise `context` to fit more.

**Don't ask it for complete lists or counts.** Asked which exposures have no owner, `gemma3:4b` named 8 of 13, and one of those had an owner. **Report** and the filters give exact answers.

The checks can't notice every mistake. Read an answer before you send it to somebody.

## What the model can do and see

- **It only writes text.** It can't scan, close, accept or change anything.
- **It runs on your computer.** There is no setting for another address, and Ollama's cloud models are refused. To switch them off in Ollama as well, set `OLLAMA_NO_CLOUD=1`.
- **It sees** hosts, ports, products, priorities, owners, tags, dates and the steps to close a problem.
- **It doesn't see** your notes, or what other servers wrote: page titles, finding details and leaked secrets. So a website you scan can't slip it instructions that way.

A bigger model answers better. In our tests, `gemma3:4b` did better than `llama3.2:3b`. Models that think first also work, but are slow without a graphics card.

The demo answers three questions by fixed rules, unless you have set up a model.

---

See also: [Exposure map and priorities](exposure-map.md) · [Are we affected?](affected.md) · [Reports and exports](reports.md)
