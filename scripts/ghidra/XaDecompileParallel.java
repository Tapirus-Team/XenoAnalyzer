// Decompile functions with Ghidra's parallel decompiler and write an
// inventory.json shaped like fast-decomp's, so the report reads either backend.
//
// args: <outdir> [limit=8] [threads=0]  (threads=0 keeps the default pool size)
// @category XenoAnalyzer

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompileConfigurer;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import generic.concurrent.GThreadPool;

public class XaDecompileParallel extends GhidraScript {

	// ParallelDecompiler.THREAD_POOL_NAME, package private upstream
	private static final String POOL = "Parallel Decompiler";
	private static final int FUNCTION_LIMIT = 200;
	private static final int TEXT_LIMIT = 20000;

	private static class Rec {
		String address = "";
		String name = "";
		long size = 0;
		String state = "failed";
		String text = "";
		String error = "";
	}

	private static class Cb extends DecompilerCallback<Rec> {
		private final java.util.Set<String> workers;

		Cb(Program program, java.util.Set<String> workers) {
			super(program, configure(program));
			this.workers = workers;
		}

		// static factory: an anonymous class built in super() must not capture Cb.this,
		// which javac rejects while the blank final field is unassigned
		private static DecompileConfigurer configure(final Program program) {
			return new DecompileConfigurer() {
				@Override
				public void configure(DecompInterface decompiler) {
					decompiler.toggleCCode(true);
					decompiler.toggleSyntaxTree(true);
					DecompileOptions options = new DecompileOptions();
					options.grabFromProgram(program);
					decompiler.setOptions(options);
				}
			};
		}

		@Override
		public Rec process(DecompileResults results, TaskMonitor monitor) {
			workers.add(Thread.currentThread().getName());
			Rec rec = new Rec();
			Function f = results.getFunction();
			Address entry = f.getEntryPoint();
			rec.address = "0x" + Long.toHexString(entry.getOffset());
			rec.name = f.getName();
			rec.size = f.getBody().getNumAddresses();
			if (results.decompileCompleted() && results.getDecompiledFunction() != null) {
				rec.state = "ok";
				rec.text = results.getDecompiledFunction().getC();
			}
			else {
				String err = results.getErrorMessage();
				rec.error = (err == null ? "" : err)
					+ " | timedOut=" + results.isTimedOut()
					+ " | cancelled=" + results.isCancelled()
					+ " | failedToStart=" + results.failedToStart()
					+ " | fn=" + (results.getDecompiledFunction() == null ? "null" : "present");
			}
			return rec;
		}
	}

	private static String esc(String s) {
		if (s == null) {
			return "";
		}
		StringBuilder b = new StringBuilder(s.length() + 16);
		for (int i = 0; i < s.length(); i++) {
			char c = s.charAt(i);
			switch (c) {
				case '\\': b.append("\\\\"); break;
				case '"': b.append("\\\""); break;
				case '\n': b.append("\\n"); break;
				case '\r': b.append("\\r"); break;
				case '\t': b.append("\\t"); break;
				default:
					if (c < 0x20) {
						b.append(String.format("\\u%04x", (int) c));
					}
					else {
						b.append(c);
					}
			}
		}
		return b.toString();
	}

	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			throw new IllegalArgumentException("usage: <outdir> [limit] [threads]");
		}
		File outDir = new File(args[0]);
		int limit = args.length > 1 ? Integer.parseInt(args[1]) : 8;
		int threads = args.length > 2 ? Integer.parseInt(args[2]) : 0;
		outDir.mkdirs();

		List<Function> all = new ArrayList<>();
		int total = 0;
		FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
		while (it.hasNext()) {
			Function f = it.next();
			if (f.isExternal()) {
				continue;
			}
			total++;
			if (all.size() < FUNCTION_LIMIT) {
				all.add(f);
			}
		}

		List<Function> targets = all.subList(0, Math.min(limit, all.size()));

		GThreadPool pool = GThreadPool.getSharedThreadPool(POOL);
		int previous = pool.getMaxThreadCount();
		if (threads > 0) {
			pool.setMaxThreadCount(threads);
		}
		long started = System.currentTimeMillis();
		List<Rec> results = Collections.synchronizedList(new ArrayList<>());
		java.util.Set<String> workers = Collections.synchronizedSet(new java.util.HashSet<>());
		try {
			ParallelDecompiler.decompileFunctions(new Cb(currentProgram, workers), currentProgram,
				targets.iterator(), results::add, monitor);
		}
		finally {
			pool.setMaxThreadCount(previous);
		}
		long elapsed = System.currentTimeMillis() - started;
		int effectiveThreads = threads > 0 ? threads : previous;
		// parallel completion order is arbitrary; keep the function order stable
		results.sort((a, b) -> Long.compare(
			Long.parseLong(a.address.substring(2), 16),
			Long.parseLong(b.address.substring(2), 16)));

		Address entry = null;
		java.util.Iterator<Address> entries = currentProgram.getSymbolTable()
			.getExternalEntryPointIterator();
		if (entries.hasNext()) {
			entry = entries.next();
		}
		StringBuilder json = new StringBuilder();
		json.append("{\n");
		json.append("  \"backend\": \"ghidra\",\n");
		json.append("  \"entry\": \"")
			.append(entry == null ? "" : "0x" + Long.toHexString(entry.getOffset()))
			.append("\",\n");
		json.append("  \"total\": ").append(total).append(",\n");
		json.append("  \"threads\": ").append(effectiveThreads).append(",\n");
		json.append("  \"workers\": ").append(workers.size()).append(",\n");
		json.append("  \"elapsed_ms\": ").append(elapsed).append(",\n");

		json.append("  \"functions\": [");
		for (int i = 0; i < all.size(); i++) {
			Function f = all.get(i);
			if (i > 0) {
				json.append(",");
			}
			json.append("\n    {\"address\": \"0x").append(Long.toHexString(f.getEntryPoint().getOffset()))
				.append("\", \"name\": \"").append(esc(f.getName()))
				.append("\", \"size\": ").append(f.getBody().getNumAddresses()).append("}");
		}
		json.append("\n  ],\n");

		json.append("  \"decompiled\": [");
		int ok = 0;
		boolean first = true;
		for (Rec rec : results) {
			if (rec.state.equals("ok")) {
				ok++;
			}
			if (!first) {
				json.append(",");
			}
			first = false;
			boolean cut = rec.text.length() > TEXT_LIMIT;
			String text = cut ? rec.text.substring(0, TEXT_LIMIT) : rec.text;
			json.append("\n    {\"address\": \"").append(rec.address)
				.append("\", \"name\": \"").append(esc(rec.name))
				.append("\", \"size\": ").append(rec.size)
				.append(", \"state\": \"").append(rec.state)
				.append("\", \"truncated\": ").append(cut)
				.append(", \"text\": \"").append(esc(text)).append("\"}");
		}
		json.append("\n  ],\n");
		json.append("  \"unresolved\": [");
		first = true;
		for (Rec rec : results) {
			if (rec.state.equals("ok")) {
				continue;
			}
			if (!first) {
				json.append(",");
			}
			first = false;
			json.append("\n    {\"address\": \"").append(rec.address)
				.append("\", \"error\": \"").append(esc(rec.error)).append("\"}");
		}
		json.append("\n  ]\n}\n");

		File target = new File(outDir, "inventory.json");
		Files.write(target.toPath(), json.toString().getBytes(StandardCharsets.UTF_8));
		println("xa-ghidra: " + ok + "/" + targets.size() + " decompiled, " + elapsed
			+ " ms, threads=" + effectiveThreads + ", workers=" + workers.size()
			+ " -> " + target.getAbsolutePath());
	}
}
