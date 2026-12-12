const bandsPath = "webapp/src/data/bands.json";

type Threshold = {
  greenBelow?: number;
  amberBelow?: number;
  greenAbove?: number;
  amberAbove?: number;
  greenAbs?: number;
  amberAbs?: number;
};

type Bands = {
  $comment?: string;
  lowerIsBetter?: Record<string, Threshold>;
  higherIsBetter?: Record<string, Threshold>;
  symmetric?: Record<string, Threshold>;
};

async function readBands(): Promise<Bands> {
  const raw = await Deno.readTextFile(bandsPath);
  return JSON.parse(raw) as Bands;
}

Deno.test("GIEN threshold fixture is explicitly labeled as simulated", async () => {
  const bands = await readBands();
  if (!bands.$comment?.includes("Values are simulated")) {
    throw new Error("Risk threshold fixture must retain its simulation label.");
  }
});

Deno.test("GIEN lower-is-better thresholds have ordered finite bounds", async () => {
  const bands = await readBands();
  const required = ["g_sri", "s_sys", "p_doom_pct", "p_doom_kernel_pct"];

  for (const key of required) {
    const spec = bands.lowerIsBetter?.[key];
    if (!spec) {
      throw new Error(`Missing lower-is-better threshold: ${key}`);
    }
    if (
      typeof spec.greenBelow !== "number" ||
      typeof spec.amberBelow !== "number" ||
      !Number.isFinite(spec.greenBelow) ||
      !Number.isFinite(spec.amberBelow) ||
      spec.greenBelow >= spec.amberBelow
    ) {
      throw new Error(`Invalid threshold ordering for ${key}`);
    }
  }
});

Deno.test("GIEN higher-is-better and symmetric bands have valid ranges", async () => {
  const bands = await readBands();
  const tee = bands.higherIsBetter?.tee_density_pct;
  const drift = bands.symmetric?.drift_sigma;

  if (
    !tee ||
    typeof tee.greenAbove !== "number" ||
    typeof tee.amberAbove !== "number" ||
    !Number.isFinite(tee.greenAbove) ||
    !Number.isFinite(tee.amberAbove) ||
    tee.greenAbove <= tee.amberAbove
  ) {
    throw new Error("TEE density higher-is-better thresholds are invalid.");
  }

  if (
    !drift ||
    typeof drift.greenAbs !== "number" ||
    typeof drift.amberAbs !== "number" ||
    !Number.isFinite(drift.greenAbs) ||
    !Number.isFinite(drift.amberAbs) ||
    drift.greenAbs >= drift.amberAbs
  ) {
    throw new Error("Drift symmetric thresholds are invalid.");
  }
});
