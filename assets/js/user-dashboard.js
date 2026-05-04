    const DB_KEY = "cmrg_db";
    const authToken = sessionStorage.getItem("cmrg_token");
    const csrfToken = sessionStorage.getItem("cmrg_csrf");
    const dataKeyB64 = sessionStorage.getItem("cmrg_data_key");
    const defaultDB = {
      routes: [
        { from: "Delhi Cantonment", to: "Ambala" },
        { from: "Ambala", to: "Pathankot" },
        { from: "Jaipur", to: "Jodhpur" },
        { from: "Pune", to: "Ahmednagar" }
      ],
      services: [
        { type: "army_det", name: "Army Detachment Alpha", pocName: "Duty Officer A", phone: "9001001001", contact: "9001001001", address: "Delhi Cantt Sector A", lat: 28.5902, lon: 77.1339 },
        { type: "military_recovery", name: "Military Recovery Unit Bravo", pocName: "Recovery Officer B", phone: "9001001002", contact: "9001001002", address: "Meerut Bypass Node", lat: 28.9845, lon: 77.7064 },
        { type: "civil_repair", name: "Shakti Heavy Repairs", pocName: "Service Manager", phone: "9001001003", contact: "9001001003", address: "NH44 Murthal", lat: 28.9346, lon: 77.0912 },
        { type: "civil_recovery", name: "Northline Recovery Services", pocName: "Dispatch Lead", phone: "9001001004", contact: "9001001004", address: "Panipat Industrial Belt", lat: 29.3909, lon: 76.9635 }
      ],
      faultCatalog: {
        "Engine Overheating": {
          remedy: "Stop vehicle in safe zone, cool engine, check coolant circulation and radiator blockage.",
          spares: ["Coolant Hose", "Radiator Cap", "Thermostat Valve"]
        },
        "Brake Pressure Failure": {
          remedy: "Inspect brake fluid line pressure and master cylinder seals before moving.",
          spares: ["Brake Fluid", "Master Cylinder Kit", "Hydraulic Seal Set"]
        },
        "Track / Suspension Damage": {
          remedy: "Stabilize platform and inspect bogie wheels, track pins, and torsion assemblies.",
          spares: ["Track Pin Set", "Road Wheel Bearing", "Suspension Bush Kit"]
        },
        "Electrical Power Loss": {
          remedy: "Check battery bus, alternator output, fuse line, and cable continuity.",
          spares: ["Heavy Fuse Set", "Battery Terminal Kit", "Alternator Belt"]
        }
      },
      incidents: [],
      speedLogs: []
    };

    function loadDB() {
      const raw = localStorage.getItem(DB_KEY);
      if (!raw) {
        localStorage.setItem(DB_KEY, JSON.stringify(defaultDB));
        return JSON.parse(JSON.stringify(defaultDB));
      }
      try {
        const parsed = JSON.parse(raw);
        return {
          ...defaultDB,
          ...parsed,
          faultCatalog: { ...defaultDB.faultCatalog, ...(parsed.faultCatalog || {}) },
          routes: parsed.routes || defaultDB.routes,
          services: (parsed.services || defaultDB.services).map((s) => ({
            ...s,
            pocName: s.pocName || "Duty Officer",
            phone: s.phone || s.contact || "",
            contact: s.contact || s.phone || ""
          })),
          incidents: parsed.incidents || [],
          speedLogs: Array.isArray(parsed.speedLogs) ? parsed.speedLogs : []
        };
      } catch {
        localStorage.setItem(DB_KEY, JSON.stringify(defaultDB));
        return JSON.parse(JSON.stringify(defaultDB));
      }
    }

    function saveDB() {
      localStorage.setItem(DB_KEY, JSON.stringify(db));
    }

    const textEncoder = new TextEncoder();
    const textDecoder = new TextDecoder();
    let cryptoKeyPromise;

    function bytesToBase64(bytes) {
      let binary = "";
      bytes.forEach((b) => { binary += String.fromCharCode(b); });
      return btoa(binary);
    }

    function base64ToBytes(base64) {
      const binary = atob(base64);
      return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    }

    async function getSessionCryptoKey() {
      if (!cryptoKeyPromise) {
        cryptoKeyPromise = crypto.subtle.importKey("raw", base64ToBytes(dataKeyB64), "AES-GCM", false, ["encrypt", "decrypt"]);
      }
      return cryptoKeyPromise;
    }

    async function encryptCoordinate(value) {
      if (value === null || value === undefined || value === "") return null;
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const key = await getSessionCryptoKey();
      const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, textEncoder.encode(String(value))));
      return {
        alg: "aes-256-gcm",
        iv: bytesToBase64(iv),
        tag: bytesToBase64(encrypted.slice(encrypted.length - 16)),
        data: bytesToBase64(encrypted.slice(0, encrypted.length - 16))
      };
    }

    async function decryptCoordinate(value) {
      if (value === null || value === undefined || value === "") return null;
      if (typeof value !== "object" || value.alg !== "aes-256-gcm") return Number(value);
      const key = await getSessionCryptoKey();
      const iv = base64ToBytes(value.iv);
      const tag = base64ToBytes(value.tag);
      const data = base64ToBytes(value.data);
      const payload = new Uint8Array(data.length + tag.length);
      payload.set(data, 0);
      payload.set(tag, data.length);
      const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, payload);
      return Number(textDecoder.decode(decrypted));
    }

    async function decryptDbCoordinates(payload) {
      return {
        ...payload,
        services: await Promise.all((payload.services || []).map(async (service) => ({
          ...service,
          lat: await decryptCoordinate(service.lat),
          lon: await decryptCoordinate(service.lon)
        }))),
        incidents: await Promise.all((payload.incidents || []).map(async (incident) => ({
          ...incident,
          lat: incident.lat === null || incident.lat === undefined ? null : await decryptCoordinate(incident.lat),
          lon: incident.lon === null || incident.lon === undefined ? null : await decryptCoordinate(incident.lon)
        })))
      };
    }

    async function apiFetch(url, options = {}) {
      const method = (options.method || "GET").toUpperCase();
      const headers = {
        ...(options.headers || {}),
        Authorization: `Bearer ${authToken}`
      };
      if (method !== "GET") {
        headers["X-CSRF-Token"] = csrfToken;
      }
      return fetch(url, { ...options, headers });
    }

    async function loadDbFromServer() {
      const res = await apiFetch("/api/db");
      if (!res.ok) throw new Error("Failed to load database from server");
      const serverDb = await decryptDbCoordinates(await res.json());
      db = {
        ...defaultDB,
        ...serverDb,
        faultCatalog: { ...defaultDB.faultCatalog, ...(serverDb.faultCatalog || {}) },
        routes: serverDb.routes || defaultDB.routes,
        services: (serverDb.services || defaultDB.services).map((s) => ({
          ...s,
          pocName: s.pocName || "Duty Officer",
          phone: s.phone || s.contact || "",
          contact: s.contact || s.phone || ""
        })),
        incidents: serverDb.incidents || [],
        speedLogs: Array.isArray(serverDb.speedLogs) ? serverDb.speedLogs : []
      };
      localStorage.setItem(DB_KEY, JSON.stringify(db));
    }

    async function saveSpeedLogToServer(speedLog) {
      const res = await apiFetch("/api/speed-logs", {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify(speedLog)
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || "Speed log sync failed");
      }
      return res.json().catch(() => ({}));
    }

    let db = loadDB();
    const vehicleFaultStructure = {
      "Engine System": [
        "Engine starting problem",
        "Engine overheating",
        "Low power / loss of pickup",
        "Excessive smoke - Black",
        "Excessive smoke - White",
        "Excessive smoke - Blue",
        "Knocking noise",
        "Oil leakage",
        "Low oil pressure",
        "Engine misfiring",
        "Excessive vibration",
        "Engine stalling",
        "High fuel consumption",
        "Turbocharger failure",
        "Timing belt/chain issue",
        "Cylinder compression loss",
        "Head gasket failure"
      ],
      "Fuel System": [
        "Fuel leakage",
        "Injector failure",
        "Fuel pump failure",
        "Clogged fuel filter",
        "Air in fuel line",
        "Poor combustion",
        "Carburetor malfunction (older vehicles)",
        "Fuel gauge malfunction",
        "Contaminated fuel"
      ],
      "Cooling System": [
        "Radiator leak",
        "Coolant leakage",
        "Water pump failure",
        "Thermostat failure",
        "Cooling fan not working",
        "Overheating in traffic",
        "Blocked radiator",
        "Hose burst"
      ],
      "Electrical System": [
        "Battery dead",
        "Alternator failure",
        "Starter motor failure",
        "Fuse blown",
        "Wiring short circuit",
        "No dashboard power",
        "Headlights not working",
        "Horn failure",
        "ECU malfunction",
        "Sensor failure",
        "Relay failure"
      ],
      "Transmission System": [
        "Gear slipping",
        "Gear not engaging",
        "Hard shifting",
        "Transmission fluid leak",
        "Clutch slipping",
        "Clutch plate worn",
        "Torque converter failure",
        "Differential noise",
        "Propeller shaft vibration"
      ],
      "Brake System": [
        "Brake failure",
        "Brake fluid leakage",
        "Brake pads worn",
        "Disc damage",
        "ABS malfunction",
        "Parking brake failure",
        "Spongy brake pedal",
        "Brake noise",
        "Uneven braking"
      ],
      "Steering System": [
        "Steering hard",
        "Steering pulling one side",
        "Steering vibration",
        "Power steering oil leak",
        "Steering rack damage",
        "Excessive play",
        "Tie rod end damage"
      ],
      "Suspension System": [
        "Shock absorber failure",
        "Leaf spring broken",
        "Coil spring damage",
        "Suspension noise",
        "Vehicle leaning",
        "Control arm damage",
        "Ball joint wear"
      ],
      "Tyre & Wheel System": [
        "Flat tyre",
        "Puncture",
        "Uneven wear",
        "Wheel alignment issue",
        "Camber problem",
        "Caster problem",
        "Toe misalignment",
        "Wheel bearing noise",
        "Rim damage",
        "Tyre burst"
      ],
      "Exhaust System": [
        "Exhaust smoke - Black",
        "Exhaust smoke - White",
        "Exhaust smoke - Blue",
        "Exhaust leak",
        "Silencer damage",
        "Catalytic converter blockage",
        "Loud exhaust noise"
      ],
      "Body / Structural System": [
        "Chassis crack",
        "Body rust",
        "Door malfunction",
        "Window glass damage",
        "Seat damage",
        "Tool box damage",
        "Canopy damage"
      ],
      "HVAC System (Heating / Ventilation / AC)": [
        "AC not cooling",
        "Compressor failure",
        "Gas leakage",
        "Heater not working",
        "Blower motor failure"
      ],
      "Drivetrain / Axle System": [
        "CV joint damage",
        "Axle shaft broken",
        "Differential gear wear",
        "Drive shaft vibration",
        "Rear axle noise"
      ],
      "Safety System": [
        "Airbag malfunction",
        "Seatbelt failure",
        "Reverse sensor failure",
        "Traction control fault",
        "Stability control error"
      ],
      "Instrumentation / Dashboard System": [
        "Speedometer failure",
        "Fuel gauge not working",
        "Temperature gauge abnormal",
        "Warning lights on",
        "Odometer malfunction"
      ]
    };
    const engineBlackSmokeFeatures = [
      "Thick black smoke at acceleration",
      "Smoke at idle",
      "Soot at exhaust tip",
      "Poor mileage",
      "Engine knocking under load",
      "Air filter dirty indicator ON (if present)"
    ];
    const engineWhiteSmokeFeatures = [
      "White smoke at cold start",
      "White smoke continuous while running",
      "Coolant level dropping",
      "Sweet smell from exhaust",
      "Misfire / rough idle",
      "Overheating symptoms present"
    ];
    const engineBlueSmokeFeatures = [
      "Blue smoke at start",
      "Blue smoke on acceleration",
      "Blue smoke while decelerating",
      "Engine oil level dropping",
      "Oily smell from exhaust",
      "Oil deposits near tailpipe"
    ];
    const vehicleFaultFeatures = {
      "Engine starting problem": [
        "No crank (starter not rotating)",
        "Slow crank",
        "Cranks but won't start",
        "Starts then stalls",
        "Needs multiple self-start attempts",
        "Clicking sound on start",
        "Starter spins but engine not turning",
        "Glow plug light not coming (diesel)",
        "Strong fuel smell while cranking",
        "White smoke during cranking (diesel)"
      ],
      "Engine overheating": [
        "Temperature gauge high / red zone",
        "Overheat warning light ON",
        "Coolant boiling sound",
        "Steam from bonnet",
        "Coolant smell",
        "Power reduced (limp mode)",
        "Heater stops giving hot air",
        "Radiator fan not running when hot",
        "Coolant level low"
      ],
      "Low power / loss of pickup": [
        "Poor acceleration",
        "Vehicle struggles uphill",
        "RPM rises but speed not increasing",
        "Black smoke on acceleration",
        "Engine feels choked",
        "Delayed throttle response",
        "High fuel consumption",
        "Turbo whistle missing (turbo vehicle)"
      ],
      "Excessive smoke - Black": engineBlackSmokeFeatures,
      "Excessive smoke - White": engineWhiteSmokeFeatures,
      "Excessive smoke - Blue": engineBlueSmokeFeatures,
      "Knocking noise": [
        "Metallic knocking at idle",
        "Knocking increases with RPM",
        "Knocking under load",
        "Vibration felt",
        "Power loss",
        "Smoke increases during knock"
      ],
      "Oil leakage": [
        "Oil puddle under engine",
        "Oil dripping visible",
        "Burning oil smell",
        "Smoke from engine bay",
        "Oil stains on underbody",
        "Frequent top-up needed"
      ],
      "Low oil pressure": [
        "Oil pressure warning light ON",
        "Oil pressure gauge low / zero",
        "Tappet/valve ticking noise",
        "Engine overheating tendency",
        "Power reduction",
        "Engine noise increases with RPM"
      ],
      "Engine misfiring": [
        "Uneven/rough idle",
        "Jerking while driving",
        "Engine vibration strong",
        "Check engine light ON",
        "Backfire sound",
        "Poor mileage / smell of unburnt fuel"
      ],
      "Excessive vibration": [
        "Strong vibration at idle",
        "Vibration increases with speed",
        "Cabin shake",
        "Engine mounts look cracked/sagging",
        "Noise + vibration together",
        "Steering wheel shake at standstill"
      ],
      "Engine stalling": [
        "Engine dies at idle",
        "Engine dies when clutch pressed",
        "Engine dies during acceleration",
        "Restarts after some time",
        "RPM drops suddenly",
        "Check engine light ON"
      ],
      "High fuel consumption": [
        "Mileage reduced suddenly",
        "Frequent refueling",
        "Black smoke present",
        "Fuel smell around vehicle",
        "Sluggish pickup",
        "Idling higher than normal"
      ],
      "Turbocharger failure": [
        "No boost / weak pickup",
        "Whistling/siren noise",
        "Black smoke under load",
        "Oil in intercooler pipe",
        "Turbo lag increase",
        "Boost warning light ON (if present)"
      ],
      "Timing belt/chain issue": [
        "Rattling sound from timing side",
        "Engine cranks but won't start",
        "Misfire + rough idle",
        "Backfire",
        "Check engine light ON",
        "Sudden power loss"
      ],
      "Cylinder compression loss": [
        "Hard starting",
        "Low power",
        "Misfire",
        "White/blue smoke",
        "Excessive crank time",
        "Engine breathing from oil cap"
      ],
      "Head gasket failure": [
        "White smoke continuous",
        "Coolant mixing with oil (milky oil)",
        "Oil in coolant tank",
        "Overheating",
        "Coolant level dropping",
        "Bubbles in coolant reservoir"
      ],
      "Fuel leakage": [
        "Fuel smell near vehicle",
        "Wet fuel lines / tank area",
        "Fuel puddle under vehicle",
        "Mileage drop",
        "Hard starting",
        "Visible dripping"
      ],
      "Injector failure": [
        "Misfire/rough idle",
        "Black smoke",
        "Knocking (diesel diesel knock)",
        "Hard start",
        "Poor mileage",
        "Engine vibration",
        "Fuel smell in exhaust"
      ],
      "Fuel pump failure": [
        "Cranks but won't start",
        "Sudden engine stall",
        "Low power at high RPM",
        "No pump sound (key ON)",
        "Long crank time",
        "Fuel pressure low (if checked)"
      ],
      "Clogged fuel filter": [
        "Poor pickup",
        "Engine stalling at load",
        "Hard start",
        "Jerking at speed",
        "RPM fluctuation",
        "Choking feeling"
      ],
      "Air in fuel line": [
        "Starts then stalls",
        "Jerking",
        "Hard starting after parking",
        "Bubbles visible in clear line (if present)",
        "Uneven idle",
        "Needs priming (diesel hand pump)"
      ],
      "Poor combustion": [
        "Black smoke",
        "Knocking",
        "Low power",
        "High fuel consumption",
        "Engine overheating tendency",
        "Rough idle"
      ],
      "Carburetor malfunction (older vehicles)": [
        "Hard start",
        "Flooding (fuel smell)",
        "Idle unstable",
        "Poor pickup",
        "Backfire",
        "Engine stalls at idle"
      ],
      "Fuel gauge malfunction": [
        "Gauge stuck / not moving",
        "Wrong readings (full always/empty always)",
        "Fuel light incorrect",
        "Range estimate wrong",
        "Gauge fluctuates suddenly"
      ],
      "Contaminated fuel": [
        "Sudden power loss after refuel",
        "Misfire/rough running",
        "Excessive smoke",
        "Engine stalls",
        "Hard start",
        "Fuel filter gets clogged quickly"
      ],
      "Radiator leak": [
        "Coolant puddle front side",
        "Wet radiator fins",
        "Sweet coolant smell",
        "Temperature rising",
        "Coolant level dropping",
        "Steam near radiator"
      ],
      "Coolant leakage": [
        "Coolant puddle anywhere",
        "White residue on hoses",
        "Frequent top-up required",
        "Overheating",
        "Sweet smell",
        "Hose clamp area wet"
      ],
      "Water pump failure": [
        "Coolant leak near pump",
        "Grinding/whining noise",
        "Overheating",
        "Coolant circulation weak",
        "Belt area wet",
        "Temperature rises quickly"
      ],
      "Thermostat failure": [
        "Engine heats too slowly (stuck open)",
        "Overheats quickly (stuck closed)",
        "Heater not working properly",
        "Temperature gauge fluctuates",
        "Coolant not flowing early"
      ],
      "Cooling fan not working": [
        "Overheats in traffic",
        "Fan not spinning when hot",
        "AC weak at idle",
        "Temperature normal on highway",
        "Fan fuse/relay suspected"
      ],
      "Overheating in traffic": [
        "Temp high at low speed",
        "Normal temp at high speed",
        "Fan weak/noisy",
        "Coolant low",
        "AC causes overheating"
      ],
      "Blocked radiator": [
        "Overheats on highway",
        "Radiator fins clogged with mud",
        "Coolant looks rusty",
        "Poor heat dissipation",
        "Fan working but still hot"
      ],
      "Hose burst": [
        "Sudden coolant spill",
        "Steam from engine bay",
        "Temperature rises suddenly",
        "Hose visibly cracked/burst",
        "Coolant smell strong"
      ],
      "Battery dead": [
        "No dashboard lights / dim lights",
        "Slow crank",
        "Clicking sound",
        "Horn weak",
        "Needs jump start",
        "Battery terminals corroded"
      ],
      "Alternator failure": [
        "Battery warning light ON",
        "Headlights dim while driving",
        "Battery drains quickly",
        "Electrical accessories weak",
        "Burning smell near alternator",
        "Whining noise"
      ],
      "Starter motor failure": [
        "Click but no crank",
        "No sound on key",
        "Crank intermittent",
        "Starter spins but engine not turning",
        "Needs tapping starter to work"
      ],
      "Fuse blown": [
        "Specific component dead (horn/lights/etc.)",
        "Fuse burnt visible",
        "Works after replacing fuse then fails again",
        "Burning smell near fuse box"
      ],
      "Wiring short circuit": [
        "Fuse blows repeatedly",
        "Burning smell",
        "Smoke from wiring",
        "Random electrical failures",
        "Sparks near battery/loom"
      ],
      "No dashboard power": [
        "Dashboard dead",
        "No ignition light",
        "No response on key",
        "Accessories not working",
        "Possible main fuse/ignition switch issue"
      ],
      "Headlights not working": [
        "One headlight dead",
        "Both headlights dead",
        "Flickering lights",
        "High beam only / low beam only",
        "Headlight warning on (if present)"
      ],
      "Horn failure": [
        "Horn silent",
        "Horn weak sound",
        "Works intermittently",
        "Horn fuse/relay suspected",
        "Steering horn pad not working"
      ],
      "ECU malfunction": [
        "Multiple warning lights",
        "No start condition",
        "Limp mode",
        "Erratic idle",
        "Sensor errors frequent"
      ],
      "Sensor failure": [
        "Check engine light ON",
        "Wrong gauge readings",
        "Poor pickup",
        "High fuel consumption",
        "Hard start",
        "Engine stalling"
      ],
      "Relay failure": [
        "Component not switching ON (fan/pump/etc.)",
        "Works when relay swapped",
        "Clicking absent",
        "Intermittent function"
      ],
      "Gear slipping": [
        "Gear jumps out",
        "RPM increases but speed not",
        "Burning smell",
        "Slipping under load",
        "Delay in engagement"
      ],
      "Gear not engaging": [
        "Gear lever stuck",
        "Grinding while selecting",
        "Clutch pressed but gear won't enter",
        "Only some gears work",
        "Needs double clutching"
      ],
      "Hard shifting": [
        "Gear changes stiff",
        "Grinding sound",
        "Worse in cold",
        "Clutch feels improper",
        "Transmission oil low"
      ],
      "Transmission fluid leak": [
        "Oil puddle near gearbox",
        "Low oil level",
        "Burning smell after drive",
        "Slipping/hard shifting",
        "Gearbox noise increases"
      ],
      "Clutch slipping": [
        "RPM rises without speed",
        "Burning smell",
        "Poor pickup in higher gears",
        "Clutch pedal abnormal",
        "Hill start difficult"
      ],
      "Clutch plate worn": [
        "Clutch slipping",
        "Clutch shudder",
        "Pedal engagement high",
        "Burning smell",
        "Poor pickup"
      ],
      "Torque converter failure": [
        "Shudder on acceleration",
        "Delayed drive engagement",
        "Overheating transmission",
        "Slipping feel",
        "RPM flare"
      ],
      "Differential noise": [
        "Whining at speed",
        "Noise on acceleration/deceleration",
        "Vibration from rear",
        "Oil leakage from diff housing",
        "Clunk on gear change"
      ],
      "Propeller shaft vibration": [
        "Vibration at certain speed",
        "Clunking sound",
        "Underbody vibration",
        "U-joint play",
        "Noise increases with speed"
      ],
      "Brake failure": [
        "Pedal goes to floor",
        "Brakes not responding",
        "Vehicle not stopping",
        "Brake warning light ON",
        "Grinding noise"
      ],
      "Brake fluid leakage": [
        "Fluid puddle near wheel",
        "Brake pedal soft/spongy",
        "Brake warning light ON",
        "Fluid reservoir low",
        "Poor braking"
      ],
      "Brake pads worn": [
        "Squealing sound",
        "Grinding sound",
        "Reduced braking",
        "Brake dust heavy",
        "Vibration on braking"
      ],
      "Disc damage": [
        "Vibration while braking",
        "Steering shake on braking",
        "Grinding sound",
        "Uneven braking",
        "Disc scoring visible"
      ],
      "ABS malfunction": [
        "ABS light ON",
        "ABS activates unnecessarily",
        "Wheel lock on hard braking",
        "Pulsation absent on hard brake"
      ],
      "Parking brake failure": [
        "Vehicle rolls on slope",
        "Handbrake lever loose",
        "Parking brake warning stays ON",
        "No holding power"
      ],
      "Spongy brake pedal": [
        "Pedal soft",
        "Pedal sinks slowly",
        "Needs pumping",
        "Brake fluid low",
        "Air in system suspected"
      ],
      "Brake noise": [
        "Squeal noise",
        "Grinding noise",
        "Noise only at low speed",
        "Noise increases while braking"
      ],
      "Uneven braking": [
        "Pulls to one side on braking",
        "One wheel hotter",
        "Uneven pad wear",
        "Vibration while braking"
      ],
      "Steering hard": [
        "Steering heavy",
        "Worse at low speed",
        "Power steering warning ON",
        "Pump whining noise",
        "Fluid low / leak"
      ],
      "Steering pulling one side": [
        "Vehicle drifts left/right",
        "Tyre wear uneven",
        "Steering not centered",
        "Alignment issue suspected"
      ],
      "Steering vibration": [
        "Steering shake at speed",
        "Vibration during braking",
        "Wheel imbalance symptoms",
        "Tyre out-of-round"
      ],
      "Power steering oil leak": [
        "Fluid puddle",
        "Low fluid reservoir",
        "Steering heavy",
        "Pump noise",
        "Wet rack/pipes"
      ],
      "Steering rack damage": [
        "Clunk while turning",
        "Excessive play",
        "Steering feels loose",
        "Fluid leak at rack",
        "Uneven steering response"
      ],
      "Excessive play": [
        "Steering wheel free play",
        "Wandering on road",
        "Delayed response",
        "Tie rod looseness"
      ],
      "Tie rod end damage": [
        "Clunk on bumps",
        "Steering play",
        "Uneven tyre wear",
        "Vibration"
      ],
      "Shock absorber failure": [
        "Bouncy ride",
        "Oil leak on shock",
        "Nose dive on braking",
        "Poor stability",
        "Uneven tyre wear"
      ],
      "Leaf spring broken": [
        "Vehicle leaning",
        "Clunk noise",
        "Rear sagging",
        "Visible cracked leaf",
        "Uneven ride height"
      ],
      "Coil spring damage": [
        "Ride height low",
        "Clunk noise",
        "Vehicle leaning",
        "Spring broken visible"
      ],
      "Suspension noise": [
        "Knocking on bumps",
        "Squeaking",
        "Clunk during turns",
        "Noise at low speed"
      ],
      "Vehicle leaning": [
        "One side lower",
        "Uneven tyre wear",
        "Poor handling",
        "Spring/shock issue"
      ],
      "Control arm damage": [
        "Clunk on bumps",
        "Steering wander",
        "Uneven tyre wear",
        "Pulling one side"
      ],
      "Ball joint wear": [
        "Clunk on bumps",
        "Steering play",
        "Uneven tyre wear",
        "Squeak while turning"
      ],
      "Flat tyre": [
        "Tyre pressure low",
        "Vehicle pulling",
        "Rim close to ground",
        "TPMS light ON (if present)"
      ],
      "Puncture": [
        "Air leak sound",
        "Nail visible",
        "Pressure drops slowly",
        "Tyre deflates overnight"
      ],
      "Uneven wear": [
        "Shoulder wear",
        "Center wear",
        "Patchy/cupping wear",
        "Vibration at speed"
      ],
      "Wheel alignment issue": [
        "Vehicle pulls one side",
        "Steering off center",
        "Uneven tyre wear",
        "Steering wheel not straight"
      ],
      "Camber problem": [
        "Inner/outer edge tyre wear",
        "Vehicle pulls",
        "Visible wheel tilt",
        "Handling instability"
      ],
      "Caster problem": [
        "Steering not self-centering",
        "Pulling one side",
        "High-speed instability",
        "Steering heavy/light imbalance"
      ],
      "Toe misalignment": [
        "Feathered tyre wear",
        "Vehicle wandering",
        "Poor straight-line stability",
        "Tyre squeal while turning"
      ],
      "Wheel bearing noise": [
        "Humming noise with speed",
        "Noise increases while turning",
        "Wheel heat high",
        "Play in wheel"
      ],
      "Rim damage": [
        "Vibration at speed",
        "Tyre losing air",
        "Visible rim bend/crack",
        "Steering shake"
      ],
      "Tyre burst": [
        "Sudden loud bang",
        "Immediate loss of control feeling",
        "Tyre shredded",
        "Vehicle pulls sharply"
      ],
      "Exhaust smoke - Black": [
        ...engineBlackSmokeFeatures,
        "Smoke from tailpipe clearly visible",
        "Strong smell from exhaust",
        "Smoke increases on acceleration"
      ],
      "Exhaust smoke - White": [
        ...engineWhiteSmokeFeatures,
        "Smoke from tailpipe clearly visible",
        "Strong smell from exhaust",
        "Smoke increases on acceleration"
      ],
      "Exhaust smoke - Blue": [
        ...engineBlueSmokeFeatures,
        "Smoke from tailpipe clearly visible",
        "Strong smell from exhaust",
        "Smoke increases on acceleration"
      ],
      "Exhaust leak": [
        "Loud exhaust sound",
        "Smell in cabin",
        "Soot marks near joints",
        "Rattling under vehicle"
      ],
      "Silencer damage": [
        "Loud exhaust noise",
        "Rattling sound",
        "Visible hole/rust",
        "Vibration underbody"
      ],
      "Catalytic converter blockage": [
        "Loss of power",
        "Engine overheating",
        "Rotten egg smell",
        "Poor acceleration",
        "Check engine light ON"
      ],
      "Loud exhaust noise": [
        "Noise increases with RPM",
        "Rattling metallic sound",
        "Exhaust hanging loose",
        "Broken clamp visible"
      ],
      "Chassis crack": [
        "Visible crack / weld break",
        "Misalignment",
        "Abnormal noise from frame",
        "Body flexing",
        "Door alignment issues"
      ],
      "Body rust": [
        "Rust visible",
        "Paint bubbling",
        "Weak metal spots",
        "Holes forming",
        "Water seepage"
      ],
      "Door malfunction": [
        "Door not closing properly",
        "Lock not working",
        "Hinges loose",
        "Door misaligned",
        "Handle broken"
      ],
      "Window glass damage": [
        "Cracked glass",
        "Glass not moving",
        "Window stuck",
        "Wind noise / water leak"
      ],
      "Seat damage": [
        "Seat broken / loose",
        "Cushion torn",
        "Seat adjustment not working",
        "Seat belt anchor issue"
      ],
      "Tool box damage": [
        "Dent/bent",
        "Lock not working",
        "Lid not closing",
        "Rust"
      ],
      "Canopy damage": [
        "Torn canopy",
        "Loose mounting",
        "Water leakage",
        "Frame bent"
      ],
      "AC not cooling": [
        "Air not cold",
        "Cooling weak at idle",
        "AC compressor not engaging",
        "AC smell",
        "AC light ON but no cooling"
      ],
      "Compressor failure": [
        "Compressor not engaging",
        "Loud grinding from compressor",
        "Belt squeal",
        "No cooling",
        "High pressure line not warming"
      ],
      "Gas leakage": [
        "Cooling weak gradually",
        "Hissing sound",
        "Oily residue on AC pipes",
        "Needs frequent gas refill"
      ],
      "Heater not working": [
        "No hot air",
        "Temp gauge normal but no heat",
        "Coolant level low",
        "Cabin stays cold"
      ],
      "Blower motor failure": [
        "No air flow",
        "Blower works only at some speeds",
        "Blower noise",
        "Fuse/relay issue suspected"
      ],
      "CV joint damage": [
        "Clicking on turning",
        "Grease leak near wheel",
        "Vibration during acceleration",
        "Torn CV boot visible"
      ],
      "Axle shaft broken": [
        "No drive to wheels",
        "Grinding noise",
        "Vehicle won't move in gear",
        "Broken shaft visible (some cases)"
      ],
      "Differential gear wear": [
        "Whining noise",
        "Clunk on load change",
        "Vibration",
        "Oil leakage from diff"
      ],
      "Drive shaft vibration": [
        "Vibration at speed",
        "Clunk sound",
        "Underbody shaking",
        "U-joint looseness"
      ],
      "Rear axle noise": [
        "Humming/whine from rear",
        "Noise increases with speed",
        "Clunk during acceleration",
        "Oil leak at axle seal"
      ],
      "Airbag malfunction": [
        "Airbag light ON",
        "Warning message on cluster",
        "Horn/steering buttons affected (clock spring)",
        "Diagnostic error codes (if scanned)"
      ],
      "Seatbelt failure": [
        "Belt not retracting",
        "Belt latch not locking",
        "Warning buzzer stays ON",
        "Belt frayed/torn"
      ],
      "Reverse sensor failure": [
        "No beep on reverse",
        "False continuous beep",
        "Reverse camera ok but sensor dead",
        "Sensor physically damaged"
      ],
      "Traction control fault": [
        "Traction control light ON",
        "Wheel spin excessive",
        "System disables itself",
        "Warning message displayed"
      ],
      "Stability control error": [
        "ESP/ESC light ON",
        "Vehicle stability assist not working",
        "Warning message",
        "System intervenes incorrectly"
      ],
      "Speedometer failure": [
        "Speed needle stuck",
        "Speed showing wrong",
        "Odometer not counting",
        "Speed fluctuating randomly"
      ],
      "Fuel gauge not working": [
        "Gauge stuck",
        "Wrong reading",
        "Fuel low warning incorrect",
        "Range estimate wrong"
      ],
      "Temperature gauge abnormal": [
        "Gauge stuck cold/hot",
        "Fluctuates suddenly",
        "Overheat light inconsistent",
        "Reads high but no actual overheating"
      ],
      "Warning lights on": [
        "Check engine light ON",
        "Battery light ON",
        "Oil light ON",
        "ABS light ON",
        "Multiple warning lights together"
      ],
      "Odometer malfunction": [
        "Not counting distance",
        "Flickers / resets",
        "Trip meter not working",
        "Display error"
      ]
    };
    const state = {
      currentLat: null,
      currentLon: null,
      selectedFaultRows: [],
      customCategories: [],
      customSubCategoriesByCategory: {},
      customFeaturesByFault: {},
      locationDetected: false,
      speedTracking: {
        isRunning: false,
        watchId: null,
        startTime: null,
        startDate: "",
        samples: [],
        above60Count: 0,
        wasAbove60: false,
        lastPoint: null
      }
    };
    let lastSubmittedIncident = null;
    let lastIncidentPdfUrl = "";

    const categoryRemedyFallbacks = {
      "Engine System": {
        remedy: "Stop in a safe place, keep the engine off if abnormal noise, smoke or high temperature is present, check oil/coolant/fuel supply, inspect belts and leaks, and call recovery if the fault persists.",
        spares: ["Engine Oil", "Coolant", "Fuel Filter", "Drive Belt", "Basic Tool Kit"]
      },
      "Fuel System": {
        remedy: "Stop away from ignition sources, inspect for leakage or air entry, check filter and pump supply, avoid repeated cranking, and repair the fuel line before movement.",
        spares: ["Fuel Filter", "Fuel Hose", "Hose Clamp Set", "Injector Cleaner", "Fuel Pump Relay"]
      },
      "Cooling System": {
        remedy: "Stop vehicle in a safe zone, allow engine to cool, check coolant level, radiator, fan, hoses and water pump area, and do not open the radiator cap while hot.",
        spares: ["Coolant", "Radiator Cap", "Coolant Hose", "Hose Clamp Set", "Thermostat"]
      },
      "Electrical System": {
        remedy: "Switch off non-essential loads, inspect battery terminals, fuses, relays, alternator belt and wiring, isolate any short circuit, and jump-start or recover only after checks.",
        spares: ["Fuse Set", "Relay Set", "Battery Terminal Kit", "Alternator Belt", "Insulation Tape"]
      },
      "Transmission System": {
        remedy: "Avoid forcing gear engagement, check clutch operation and transmission oil leakage, move only at low load if safe, and arrange workshop inspection for slipping or grinding.",
        spares: ["Transmission Oil", "Clutch Cable/Kit", "Gear Linkage Bush", "Hydraulic Fluid"]
      },
      "Brake System": {
        remedy: "Stop immediately in a safe place, do not continue normal driving, check brake fluid level, visible leaks, pedal pressure, pads/discs and ABS warning, then recover if braking is weak.",
        spares: ["Brake Fluid", "Brake Pad Set", "Hydraulic Seal Kit", "Brake Hose", "Bleeding Kit"]
      },
      "Steering System": {
        remedy: "Reduce speed, stop safely, check power steering fluid/leaks, tie rod ends, steering rack play and tyre condition, and recover if steering is heavy or loose.",
        spares: ["Power Steering Fluid", "Tie Rod End", "Steering Hose", "Rack Boot"]
      },
      "Suspension System": {
        remedy: "Drive slowly only if stable, inspect springs, shock absorbers, control arms and mounting points, avoid rough ground, and recover if the vehicle is leaning or unstable.",
        spares: ["Shock Absorber", "Suspension Bush Kit", "Ball Joint", "Spring Clamp"]
      },
      "Tyre & Wheel System": {
        remedy: "Stop on level ground, secure the vehicle, inspect tyre pressure, puncture, rim damage and wheel nuts, fit spare wheel if serviceable, and avoid high speed after repair.",
        spares: ["Spare Wheel", "Puncture Repair Kit", "Wheel Nut Set", "Jack", "Tyre Inflator"]
      },
      "Exhaust System": {
        remedy: "Inspect exhaust pipe, silencer, clamps and smoke condition, avoid enclosed areas if fumes are present, and continue only if leakage/noise does not affect safety.",
        spares: ["Exhaust Clamp", "Gasket", "Silencer Mount", "Heat Wrap"]
      },
      "Body / Structural System": {
        remedy: "Inspect chassis/body damage, secure loose panels and equipment, avoid load stress on cracked parts, and recover if structural alignment or mounting safety is doubtful.",
        spares: ["Fastener Kit", "Body Clamp", "Welding Support Kit", "Rust Treatment"]
      },
      "HVAC System (Heating / Ventilation / AC)": {
        remedy: "Check compressor engagement, belt, blower, fuse and visible gas/oil leakage, isolate HVAC if it affects engine load, and repair at workshop.",
        spares: ["AC Fuse/Relay", "Cabin Filter", "Blower Resistor", "AC Belt"]
      },
      "Drivetrain / Axle System": {
        remedy: "Stop if grinding, clicking or loss of drive is present, inspect axle/CV/propeller shaft and differential leaks, avoid further movement under load, and recover if damaged.",
        spares: ["CV Boot Kit", "U-Joint", "Differential Oil", "Axle Seal"]
      },
      "Safety System": {
        remedy: "Drive cautiously only if essential, check warning lamps and related sensors, avoid aggressive manoeuvres, and send for diagnostic scan before full operation.",
        spares: ["Sensor Connector Kit", "ABS Sensor", "Fuse Set", "Diagnostic Scan"]
      },
      "Instrumentation / Dashboard System": {
        remedy: "Cross-check the warning with physical symptoms, inspect fuses, sensors and connectors, note the readings, and diagnose before relying on the instrument display.",
        spares: ["Fuse Set", "Sensor Connector Kit", "Instrument Relay", "Diagnostic Scan"]
      }
    };

    const loggedUser = sessionStorage.getItem("cmrg_user");
    if (!loggedUser) {
      window.location.href = "index.html";
    }
    if (!authToken || !csrfToken || !dataKeyB64) {
      sessionStorage.removeItem("cmrg_user");
      sessionStorage.removeItem("cmrg_role");
      sessionStorage.removeItem("cmrg_csrf");
      sessionStorage.removeItem("cmrg_data_key");
      window.location.href = "index.html";
    }
    document.getElementById("loggedUser").textContent = loggedUser;
    document.getElementById("logoutUserBtn").addEventListener("click", () => {
      sessionStorage.removeItem("cmrg_user");
      sessionStorage.removeItem("cmrg_token");
      sessionStorage.removeItem("cmrg_role");
      sessionStorage.removeItem("cmrg_csrf");
      sessionStorage.removeItem("cmrg_data_key");
      window.location.href = "index.html";
    });

    function updateClock() {
      const now = new Date();
      document.getElementById("systemDate").textContent = now.toLocaleDateString();
      document.getElementById("systemTime").textContent = now.toLocaleTimeString();
      document.getElementById("faultDate").value = now.toISOString().slice(0, 10);
      document.getElementById("faultTime").value = now.toTimeString().slice(0, 8);
    }
    updateClock();
    setInterval(updateClock, 1000);

    function openTab(tabId) {
      const targetBtn = document.querySelector(`.tab-btn[data-tab="${tabId}"]`);
      const targetPanel = document.getElementById(tabId);
      if (!targetBtn || !targetPanel) return;
      document.querySelectorAll(".tab-btn").forEach((x) => x.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((x) => x.classList.remove("active"));
      targetBtn.classList.add("active");
      targetPanel.classList.add("active");
      if (tabId === "maptab") setTimeout(() => map.invalidateSize(), 150);
    }

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        openTab(btn.dataset.tab);
      });
    });

    function formatDateTime(value) {
      if (!value) return "-";
      const d = new Date(value);
      if (Number.isNaN(d.getTime())) return "-";
      return d.toLocaleString();
    }

    function formatDateOnly(value) {
      if (!value) return "-";
      const d = new Date(value);
      if (Number.isNaN(d.getTime())) return "-";
      return d.toLocaleDateString();
    }

    function formatTimeOnly(value) {
      if (!value) return "-";
      const d = new Date(value);
      if (Number.isNaN(d.getTime())) return "-";
      return d.toLocaleTimeString();
    }

    function getSpeedBand(speedKmh) {
      if (!Number.isFinite(speedKmh) || speedKmh < 0) {
        return { label: "Waiting for speed data", className: "idle" };
      }
      if (speedKmh < 40) {
        return { label: "Below 40 km/h (Green)", className: "safe" };
      }
      if (speedKmh <= 60) {
        return { label: "40-60 km/h (Yellow)", className: "warn" };
      }
      return { label: "Above 60 km/h (Red)", className: "over" };
    }

    function updateSpeedBadge(speedKmh) {
      const badge = document.getElementById("speedBandBadge");
      const band = getSpeedBand(speedKmh);
      badge.className = `speed-status ${band.className}`;
      badge.textContent = band.label;
      updateSpeedometer(speedKmh, band.className);
    }

    function updateSpeedometer(speedKmh, bandClassName = null) {
      const gauge = document.getElementById("speedometerGauge");
      const digital = document.getElementById("speedometerDigital");
      const value = Number.isFinite(speedKmh) && speedKmh >= 0 ? Math.max(0, speedKmh) : 0;
      const clamped = Math.min(150, value);
      const angle = -120 + (clamped / 150) * 240;
      const resolvedBand = bandClassName || getSpeedBand(speedKmh).className;

      gauge.style.setProperty("--needle-rotate", `${angle}deg`);
      gauge.classList.remove("safe", "warn", "over", "idle");
      gauge.classList.add(resolvedBand);
      digital.textContent = value.toFixed(1);
    }

    function setSpeedButtons() {
      const canStart = state.locationDetected && !state.speedTracking.isRunning;
      document.getElementById("speedStartBtn").disabled = !canStart;
      document.getElementById("speedStopBtn").disabled = !state.speedTracking.isRunning;
      document.getElementById("openSpeedTabBtn").disabled = !state.locationDetected;
    }

    function setSpeedSyncBadge(status, text) {
      const badge = document.getElementById("speedSyncBadge");
      badge.className = "sync-badge";
      if (status) badge.classList.add(status);
      badge.textContent = text;
    }

    function renderSpeedLogs() {
      const body = document.getElementById("speedLogTableBody");
      const logs = Array.isArray(db.speedLogs) ? db.speedLogs : [];
      const userLogs = logs.filter((log) => String(log.userId || "") === String(loggedUser))
        .sort((a, b) => new Date(b.startAt || 0) - new Date(a.startAt || 0));
      if (!userLogs.length) {
        body.innerHTML = `<tr><td colspan="6">No speed logs yet for ${loggedUser}.</td></tr>`;
        return;
      }
      body.innerHTML = userLogs.map((log) => `
        <tr>
          <td>${log.userId || "-"}</td>
          <td>${formatDateOnly(log.startAt)}</td>
          <td>${formatTimeOnly(log.startAt)}</td>
          <td>${formatTimeOnly(log.stopAt)}</td>
          <td>${Number(log.averageSpeedKmh || 0).toFixed(2)}</td>
          <td>${Number(log.above60Count || 0)}</td>
        </tr>
      `).join("");
    }

    function resetSpeedSessionUi() {
      document.getElementById("liveSpeedValue").textContent = "0.00 km/h";
      document.getElementById("speedSampleCount").textContent = "0";
      document.getElementById("speedHighCount").textContent = "0";
      document.getElementById("speedSessionStart").textContent = "-";
      setSpeedSyncBadge("", "Sync: idle");
      updateSpeedBadge(NaN);
      updateSpeedometer(NaN, "idle");
    }

    function handleSpeedPositionUpdate(pos) {
      const tracker = state.speedTracking;
      if (!tracker.isRunning) return;
      const lat = Number(pos.coords.latitude);
      const lon = Number(pos.coords.longitude);
      const timestamp = Number(pos.timestamp || Date.now());
      let speedKmh = Number.isFinite(pos.coords.speed) && pos.coords.speed >= 0 ? pos.coords.speed * 3.6 : NaN;

      if (!Number.isFinite(speedKmh) && tracker.lastPoint) {
        const dtMs = timestamp - tracker.lastPoint.timestamp;
        if (dtMs > 0) {
          const distKm = haversineKm(tracker.lastPoint.lat, tracker.lastPoint.lon, lat, lon);
          speedKmh = (distKm * 3600000) / dtMs;
        }
      }

      tracker.lastPoint = { lat, lon, timestamp };
      setCurrentCoords(lat, lon);

      if (Number.isFinite(speedKmh) && speedKmh >= 0) {
        tracker.samples.push(speedKmh);
        const nowAbove60 = speedKmh > 60;
        if (nowAbove60 && !tracker.wasAbove60) tracker.above60Count += 1;
        tracker.wasAbove60 = nowAbove60;
        document.getElementById("liveSpeedValue").textContent = `${speedKmh.toFixed(2)} km/h`;
        document.getElementById("speedSampleCount").textContent = String(tracker.samples.length);
        document.getElementById("speedHighCount").textContent = String(tracker.above60Count);
        updateSpeedBadge(speedKmh);
      }
    }

    function startSpeedTracking() {
      const msg = document.getElementById("speedTrackMsg");
      if (!state.locationDetected) {
        msg.textContent = "Detect your location first in the Location + Route tab.";
        setSpeedButtons();
        return;
      }
      if (!navigator.geolocation) {
        msg.textContent = "Geolocation not supported by this browser.";
        return;
      }
      if (state.speedTracking.isRunning) {
        msg.textContent = "Speed detection is already running.";
        return;
      }

      const now = new Date();
      state.speedTracking = {
        isRunning: true,
        watchId: null,
        startTime: now.toISOString(),
        startDate: now.toISOString().slice(0, 10),
        samples: [],
        above60Count: 0,
        wasAbove60: false,
        lastPoint: state.currentLat !== null && state.currentLon !== null
          ? { lat: Number(state.currentLat), lon: Number(state.currentLon), timestamp: Date.now() }
          : null
      };
      document.getElementById("speedSessionStart").textContent = formatDateTime(state.speedTracking.startTime);
      document.getElementById("speedSampleCount").textContent = "0";
      document.getElementById("speedHighCount").textContent = "0";
      document.getElementById("speedLogMsg").textContent = "";
      setSpeedSyncBadge("pending", "Sync: pending");
      msg.textContent = "Speed detection started. Move the vehicle to collect speed samples.";
      updateSpeedBadge(NaN);
      setSpeedButtons();

      state.speedTracking.watchId = navigator.geolocation.watchPosition(
        handleSpeedPositionUpdate,
        () => {
          msg.textContent = "Unable to read speed/location updates while tracking.";
        },
        geoOptions
      );
    }

    async function stopSpeedTracking() {
      const tracker = state.speedTracking;
      const msg = document.getElementById("speedTrackMsg");
      if (!tracker.isRunning) {
        msg.textContent = "Speed detection is not running.";
        setSpeedButtons();
        return;
      }
      if (tracker.watchId !== null) {
        navigator.geolocation.clearWatch(tracker.watchId);
      }
      const stopAt = new Date().toISOString();
      const avg = tracker.samples.length
        ? tracker.samples.reduce((sum, val) => sum + val, 0) / tracker.samples.length
        : 0;
      const newLog = {
        userId: loggedUser,
        date: tracker.startDate,
        startAt: tracker.startTime,
        stopAt,
        averageSpeedKmh: Number(avg.toFixed(2)),
        above60Count: tracker.above60Count,
        sampleCount: tracker.samples.length
      };
      if (!Array.isArray(db.speedLogs)) db.speedLogs = [];
      db.speedLogs.push(newLog);
      saveDB();
      let syncNote = "Saved locally only.";
      try {
        await saveSpeedLogToServer(newLog);
        syncNote = "Synced to server.";
        setSpeedSyncBadge("ok", "Sync: synced to server");
      } catch {
        syncNote = "Server sync failed; saved locally.";
        setSpeedSyncBadge("err", "Sync: failed (saved locally)");
      }
      renderSpeedLogs();

      state.speedTracking = {
        isRunning: false,
        watchId: null,
        startTime: null,
        startDate: "",
        samples: [],
        above60Count: 0,
        wasAbove60: false,
        lastPoint: null
      };
      setSpeedButtons();
      msg.textContent = `Speed detection stopped. Session saved. Average speed: ${newLog.averageSpeedKmh.toFixed(2)} km/h. Above 60 count: ${newLog.above60Count}. ${syncNote}`;
      document.getElementById("speedLogMsg").textContent = `Log table updated for the current user. ${syncNote}`;
      updateSpeedBadge(NaN);
    }

    document.getElementById("openSpeedTabBtn").addEventListener("click", () => openTab("speedmonitor"));
    document.getElementById("openSpeedLogsTabBtn").addEventListener("click", () => openTab("speedlogs"));
    document.getElementById("speedStartBtn").addEventListener("click", startSpeedTracking);
    document.getElementById("speedStopBtn").addEventListener("click", stopSpeedTracking);
    document.getElementById("refreshSpeedLogsBtn").addEventListener("click", () => {
      renderSpeedLogs();
      document.getElementById("speedLogMsg").textContent = `Showing speed logs for user ${loggedUser}.`;
    });
    resetSpeedSessionUi();
    setSpeedButtons();
    renderSpeedLogs();

    const fromSelect = document.getElementById("routeFrom");
    const toSelect = document.getElementById("routeTo");

    function loadRouteOptions() {
      const points = Array.from(new Set(db.routes.flatMap((r) => [r.from, r.to])));
      const options = points.map((p) => `<option value="${p}">${p}</option>`).join("");
      fromSelect.innerHTML = options;
      toSelect.innerHTML = options;
      if (points.length > 1) toSelect.selectedIndex = 1;
      renderAdvisory();
    }

    fromSelect.addEventListener("change", renderAdvisory);
    toSelect.addEventListener("change", renderAdvisory);

    const faultCategorySelect = document.getElementById("faultCategory");
    const faultTypeSelect = document.getElementById("faultType");
    const remedyFaultSelect = document.getElementById("remedyFault");
    function loadFaultCategoryOptions() {
      const categories = [...new Set([...Object.keys(vehicleFaultStructure), ...state.customCategories])];
      faultCategorySelect.innerHTML = `<option value="">Select fault category</option>` + categories.map((c) => `<option>${c}</option>`).join("");
      loadFaultSubCategoryOptions();
    }

    function loadFaultSubCategoryOptions() {
      const category = faultCategorySelect.value;
      const baseSubCategories = category ? vehicleFaultStructure[category] || [] : [];
      const customSubCategories = category ? state.customSubCategoriesByCategory[category] || [] : [];
      const subCategories = [...new Set([...baseSubCategories, ...customSubCategories])];
      const html = `<option value="">Select fault sub-category</option>` + subCategories.map((f) => `<option>${f}</option>`).join("");
      faultTypeSelect.innerHTML = html;
      loadFeatureOptions();
    }

    function loadFeatureOptions() {
      const selectedFault = faultTypeSelect.value;
      const baseFeatures = selectedFault ? vehicleFaultFeatures[selectedFault] || [] : [];
      const customFeatures = selectedFault ? state.customFeaturesByFault[selectedFault] || [] : [];
      const features = [...new Set([...baseFeatures, ...customFeatures])];
      const esc = (value) => String(value)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;");
      const html = features.length
        ? features.map((feature, i) => `<label class="feature-option"><input type="checkbox" id="featureOpt${i}" value="${esc(feature)}"><span>${esc(feature)}</span></label>`).join("")
        : `<span class="note">No features available for this fault.</span>`;
      document.getElementById("featureInput").innerHTML = html;
    }

    function loadRemedyFaultOptions() {
      const structuredFaults = Object.values(vehicleFaultStructure).flat();
      const faults = [...new Set([...Object.keys(db.faultCatalog), ...structuredFaults])];
      const html = `<option value="">Select fault type</option>` + faults.map((f) => `<option>${f}</option>`).join("");
      remedyFaultSelect.innerHTML = html;
    }
    faultCategorySelect.addEventListener("change", loadFaultSubCategoryOptions);
    faultTypeSelect.addEventListener("change", loadFeatureOptions);

    function normalizeKey(value) {
      return String(value || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
    }

    function findCatalogFaultKey(faultName) {
      const keys = Object.keys(db.faultCatalog);
      if (!keys.length || !faultName) return null;
      const target = normalizeKey(faultName);
      const exact = keys.find((k) => normalizeKey(k) === target);
      if (exact) return exact;
      const contains = keys.find((k) => normalizeKey(k).includes(target) || target.includes(normalizeKey(k)));
      if (contains) return contains;

      // Last-resort fuzzy match for variant labels like "Overheating in traffic" -> "Engine Overheating".
      const targetTokens = new Set(target.split(" ").filter((t) => t.length > 3));
      let bestKey = null;
      let bestScore = 0;
      keys.forEach((k) => {
        const keyTokens = new Set(normalizeKey(k).split(" ").filter((t) => t.length > 3));
        let overlap = 0;
        targetTokens.forEach((t) => { if (keyTokens.has(t)) overlap += 1; });
        if (overlap > bestScore) {
          bestScore = overlap;
          bestKey = k;
        }
      });
      return bestScore > 0 ? bestKey : null;
    }

    function findFaultCategory(faultName) {
      const target = normalizeKey(faultName);
      if (!target) return "";
      return Object.entries(vehicleFaultStructure).find(([, faults]) =>
        faults.some((fault) => normalizeKey(fault) === target)
      )?.[0] || "";
    }

    function inferFaultRemedy(faultName) {
      const category = findFaultCategory(faultName);
      const base = categoryRemedyFallbacks[category] || {
        remedy: "Record the visible symptoms, stop in a safe place if operation is unsafe, inspect the affected assembly, and escalate to recovery/workshop support if the fault cannot be cleared.",
        spares: ["Basic Tool Kit", "Fastener Kit", "Diagnostic Check"]
      };
      const key = normalizeKey(faultName);
      const spares = new Set(base.spares || []);
      let remedy = base.remedy;

      if (key.includes("overheat") || key.includes("coolant") || key.includes("radiator")) {
        remedy = "Stop vehicle in a safe zone, allow engine to cool, check coolant level, radiator blockage/leakage, hose condition and fan operation. Do not continue if temperature rises again.";
        ["Coolant", "Radiator Cap", "Coolant Hose", "Hose Clamp Set"].forEach((sp) => spares.add(sp));
      } else if (key.includes("brake")) {
        remedy = "Stop immediately, check brake fluid level/leakage and pedal pressure, inspect pads/discs/lines, and do not continue normal movement until braking is restored.";
        ["Brake Fluid", "Brake Hose", "Brake Pad Set", "Hydraulic Seal Kit"].forEach((sp) => spares.add(sp));
      } else if (key.includes("battery") || key.includes("alternator") || key.includes("starter") || key.includes("fuse") || key.includes("wiring")) {
        remedy = "Inspect battery terminals, fuses, relays, alternator belt/output and starter wiring. Isolate short circuits and use jump-start only after confirming cables are safe.";
        ["Fuse Set", "Relay Set", "Battery Terminal Kit", "Alternator Belt"].forEach((sp) => spares.add(sp));
      } else if (key.includes("tyre") || key.includes("puncture") || key.includes("wheel") || key.includes("rim")) {
        remedy = "Stop on level ground, secure the vehicle, inspect tyre/rim and wheel nuts, fit a serviceable spare or repair puncture, then proceed slowly for re-check.";
        ["Spare Wheel", "Puncture Repair Kit", "Jack", "Wheel Nut Set"].forEach((sp) => spares.add(sp));
      } else if (key.includes("fuel") || key.includes("injector") || key.includes("pump")) {
        remedy = "Keep away from ignition sources, inspect fuel leakage/filter/pump/injector symptoms, prime only if safe, and repair leaks before attempting movement.";
        ["Fuel Filter", "Fuel Hose", "Hose Clamp Set", "Fuel Pump Relay"].forEach((sp) => spares.add(sp));
      }

      return {
        remedy,
        spares: Array.from(spares)
      };
    }

    function buildAutoRemedyBundle(faults) {
      const uniqueFaults = [...new Set((faults || []).filter(Boolean))];
      const remedyLines = [];
      const spareSet = new Set();

      uniqueFaults.forEach((fault) => {
        const matchKey = findCatalogFaultKey(fault);
        if (!matchKey || !db.faultCatalog[matchKey]) {
          const fallback = inferFaultRemedy(fault);
          remedyLines.push(`${fault}: ${fallback.remedy}`);
          fallback.spares.forEach((sp) => spareSet.add(sp));
          return;
        }
        const info = db.faultCatalog[matchKey];
        remedyLines.push(`${fault}: ${info.remedy || "No remedy configured."}`);
        (info.spares || []).forEach((sp) => spareSet.add(sp));
      });

      return {
        remedies: remedyLines,
        spares: Array.from(spareSet)
      };
    }

    function renderAutoRemedy(bundle) {
      const remedyText = document.getElementById("autoRemedyText");
      const spareList = document.getElementById("autoSparesList");
      if (!bundle || !bundle.remedies?.length) {
        remedyText.textContent = "Auto remedy will appear here after incident submission.";
        spareList.innerHTML = "";
        return;
      }
      remedyText.innerHTML = bundle.remedies.map((line) => `<div>${line}</div>`).join("");
      spareList.innerHTML = bundle.spares.length
        ? bundle.spares.map((s) => `<div class="item">${s}</div>`).join("")
        : '<div class="item">No spares identified from current catalog mapping.</div>';
    }

    function resolveIncidentSpares(incident) {
      const existing = Array.isArray(incident?.autoSpares) ? incident.autoSpares.filter(Boolean) : [];
      if (existing.length) return [...new Set(existing)];

      const faults = Array.isArray(incident?.faultTypes) && incident.faultTypes.length
        ? incident.faultTypes
        : [incident?.faultType].filter(Boolean);
      const category = incident?.faultCategory ? [incident.faultCategory] : [];
      return buildAutoRemedyBundle([...faults, ...category]).spares;
    }

    async function convertImageToJpeg(dataUrl) {
      return new Promise((resolve) => {
        const img = new Image();
        img.onload = () => {
          try {
            const canvas = document.createElement("canvas");
            canvas.width = img.naturalWidth || img.width || 1;
            canvas.height = img.naturalHeight || img.height || 1;
            const ctx = canvas.getContext("2d");
            if (!ctx) {
              resolve(null);
              return;
            }
            ctx.drawImage(img, 0, 0);
            resolve({
              dataUrl: canvas.toDataURL("image/jpeg", 0.9),
              width: canvas.width,
              height: canvas.height
            });
          } catch {
            resolve(null);
          }
        };
        img.onerror = () => resolve(null);
        img.src = dataUrl;
      });
    }

    let reportLogoPromise = null;
    async function loadReportLogoJpeg() {
      if (!reportLogoPromise) {
        reportLogoPromise = new Promise((resolve) => {
          const img = new Image();
          img.onload = () => {
            try {
              const canvas = document.createElement("canvas");
              canvas.width = img.naturalWidth || img.width || 1;
              canvas.height = img.naturalHeight || img.height || 1;
              const ctx = canvas.getContext("2d");
              if (!ctx) {
                resolve(null);
                return;
              }
              ctx.drawImage(img, 0, 0);
              resolve({
                dataUrl: canvas.toDataURL("image/jpeg", 0.92),
                width: canvas.width,
                height: canvas.height
              });
            } catch {
              resolve(null);
            }
          };
          img.onerror = () => resolve(null);
          img.src = "/logo.png";
        });
      }
      return reportLogoPromise;
    }

    function escapePdfText(value) {
      return String(value ?? "").replace(/[\\()]/g, "\\$&").replace(/[^\x09\x0A\x0D\x20-\x7E]/g, "");
    }

    function splitReportLine(line, max = 92) {
      const words = String(line ?? "").split(/\s+/).filter(Boolean);
      const lines = [];
      let current = "";
      words.forEach((word) => {
        const next = current ? `${current} ${word}` : word;
        if (next.length > max && current) {
          lines.push(current);
          current = word;
        } else {
          current = next;
        }
      });
      if (current) lines.push(current);
      return lines.length ? lines : [""];
    }

    function setIncidentPdfLink(fileName, blob) {
      const link = document.getElementById("incidentPdfLink");
      if (!link) return "";
      if (lastIncidentPdfUrl) URL.revokeObjectURL(lastIncidentPdfUrl);
      lastIncidentPdfUrl = URL.createObjectURL(blob);
      link.href = lastIncidentPdfUrl;
      link.download = fileName;
      link.textContent = "Open PDF";
      link.classList.remove("hidden");
      return lastIncidentPdfUrl;
    }

    function downloadPdfBlob(fileName, blob) {
      const url = setIncidentPdfLink(fileName, blob);
      if (!url) return;
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
    }

    function buildFallbackPdfBlob(title, lines) {
      const pageHeight = 842;
      const marginX = 42;
      const startY = 800;
      const lineHeight = 14;
      const pages = [];
      let pageLines = [];
      let y = startY;

      lines.flatMap((line) => splitReportLine(line)).forEach((line) => {
        if (y < 48) {
          pages.push(pageLines);
          pageLines = [];
          y = startY;
        }
        pageLines.push({ text: line, y });
        y -= lineHeight;
      });
      pages.push(pageLines);

      const objects = ["<< /Type /Catalog /Pages 2 0 R >>"];
      const pageKids = [];
      const contentObjectStart = 3;
      pages.forEach((page, index) => {
        const contentObjectId = contentObjectStart + index * 2;
        const pageObjectId = contentObjectId + 1;
        const content = [
          "BT",
          "/F1 11 Tf",
          `${marginX} ${startY + 20} Td`,
          `(${escapePdfText(title)}) Tj`,
          "ET",
          ...page.flatMap((entry) => [
            "BT",
            "/F1 10 Tf",
            `${marginX} ${entry.y} Td`,
            `(${escapePdfText(entry.text)}) Tj`,
            "ET"
          ])
        ].join("\n");
        objects.push(`<< /Length ${content.length} >>\nstream\n${content}\nendstream`);
        objects.push(`<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 ${pageHeight}] /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> /Contents ${contentObjectId} 0 R >>`);
        pageKids.push(`${pageObjectId} 0 R`);
      });
      objects.splice(1, 0, `<< /Type /Pages /Kids [${pageKids.join(" ")}] /Count ${pages.length} >>`);

      let pdf = "%PDF-1.4\n";
      const offsets = [0];
      objects.forEach((object, index) => {
        offsets.push(pdf.length);
        pdf += `${index + 1} 0 obj\n${object}\nendobj\n`;
      });
      const xrefOffset = pdf.length;
      pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
      offsets.slice(1).forEach((offset) => {
        pdf += `${String(offset).padStart(10, "0")} 00000 n \n`;
      });
      pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF`;

      return new Blob([pdf], { type: "application/pdf" });
    }

    function downloadIncidentPdfFallback(incident) {
      const title = "CIVIL MIL RECOVERY GRID AOS DIV - INCIDENT REPORT";
      const lines = [
        `Incident ID: ${incident.id}`,
        `User: ${incident.user}`,
        `Date / Time: ${`${incident.date || ""} ${incident.time || ""}`.trim()}`,
        `Vehicle No: ${incident.vehNo}`,
        `Vehicle Type: ${incident.vehType}`,
        `Odometer (KM): ${incident.odometerKm ?? ""}`,
        `Load Condition: ${incident.loadCondition}`,
        `Severity: ${incident.severityLevel}`,
        `Road Type: ${incident.roadType}`,
        `Speed before issue: ${incident.speedBeforeIssue || ""}`,
        `Fault Category: ${incident.faultCategory || ""}`,
        `Faults: ${(incident.faultTypes || []).join(", ")}`,
        `Visible Features: ${(incident.features || []).join(", ")}`,
        `Location (Lat, Lon): ${incident.lat ?? ""}, ${incident.lon ?? ""}`,
        `Route: ${incident.routeFrom || ""} -> ${incident.routeTo || ""}`,
        `Auto Remedies: ${(incident.autoRemedies || []).join(" | ")}`,
        `Spares Required: ${resolveIncidentSpares(incident).join(", ")}`,
        `Photo Count: ${(incident.photos || []).length}`,
        `Photo Details: ${(incident.photos || []).map((p, i) => `Photo ${i + 1}: Shot=${p.shotType || "-"}, Angle=${p.viewAngle || "-"}, Evidence=${p.evidence || "-"}`).join(" | ")}`
      ];
      const fileName = `incident-report-${incident.id}.pdf`;
      downloadPdfBlob(fileName, buildFallbackPdfBlob(title, lines));
    }

    async function downloadIncidentPdf(incident) {
      if (!window.jspdf || !window.jspdf.jsPDF) {
        downloadIncidentPdfFallback(incident);
        return;
      }

      const { jsPDF } = window.jspdf;
      const doc = new jsPDF({ unit: "mm", format: "a4" });
      const margin = 12;
      const maxWidth = 186;
      let y = 12;
      const pageWidth = doc.internal.pageSize.getWidth();

      const logo = await loadReportLogoJpeg();
      if (logo?.dataUrl) {
        const maxLogoWidth = 34;
        const maxLogoHeight = 18;
        const logoRatio = Math.min(maxLogoWidth / logo.width, maxLogoHeight / logo.height);
        const logoWidth = Math.max(12, logo.width * logoRatio);
        const logoHeight = Math.max(8, logo.height * logoRatio);
        const logoX = pageWidth - margin - logoWidth;
        const logoY = 10;
        try {
          doc.addImage(logo.dataUrl, "JPEG", logoX, logoY, logoWidth, logoHeight);
          y = Math.max(y, logoY + logoHeight + 3);
        } catch {
          // Continue report generation even if logo embedding fails.
        }
      }

      const addBlock = (label, value) => {
        const text = `${label}: ${value ?? ""}`;
        const lines = doc.splitTextToSize(text, maxWidth);
        if (y + (lines.length * 6) > 285) {
          doc.addPage();
          y = 12;
        }
        doc.text(lines, margin, y);
        y += lines.length * 6;
      };

      doc.setFontSize(13);
      doc.text("CIVIL MIL RECOVERY GRID AOS DIV - INCIDENT REPORT", margin, y);
      y += 8;
      doc.setFontSize(10);

      addBlock("Incident ID", incident.id);
      addBlock("User", incident.user);
      addBlock("Date / Time", `${incident.date || ""} ${incident.time || ""}`.trim());
      addBlock("Vehicle No", incident.vehNo);
      addBlock("Vehicle Type", incident.vehType);
      addBlock("Odometer (KM)", incident.odometerKm ?? "");
      addBlock("Load Condition", incident.loadCondition);
      addBlock("Severity", incident.severityLevel);
      addBlock("Road Type", incident.roadType);
      addBlock("Speed before issue", incident.speedBeforeIssue || "");
      addBlock("Fault Category", incident.faultCategory || "");
      addBlock("Faults", (incident.faultTypes || []).join(", "));
      addBlock("Visible Features", (incident.features || []).join(", "));
      addBlock("Location (Lat, Lon)", `${incident.lat ?? ""}, ${incident.lon ?? ""}`);
      addBlock("Route", `${incident.routeFrom || ""} -> ${incident.routeTo || ""}`);
      addBlock("Auto Remedies", (incident.autoRemedies || []).join(" | "));
      addBlock("Spares Required", resolveIncidentSpares(incident).join(", "));

      const photoLines = (incident.photos || []).map((p, i) => {
        return `Photo ${i + 1}: Shot=${p.shotType || "-"}, Angle=${p.viewAngle || "-"}, Evidence=${p.evidence || "-"}`;
      });
      addBlock("Photo Count", String((incident.photos || []).length));
      addBlock("Photo Details", photoLines.join(" | "));

      const photos = incident.photos || [];
      for (let i = 0; i < photos.length; i += 1) {
        const photo = photos[i];
        if (!photo?.dataUrl) continue;

        const caption = `Photo ${i + 1} - Shot: ${photo.shotType || "-"}, View: ${photo.viewAngle || "-"}, Evidence: ${photo.evidence || "-"}`;
        const captionLines = doc.splitTextToSize(caption, maxWidth);
        const captionHeight = captionLines.length * 5;

        const converted = await convertImageToJpeg(photo.dataUrl);
        if (!converted?.dataUrl) {
          addBlock(`Photo ${i + 1}`, "Unable to process image for PDF.");
          continue;
        }

        const maxImageWidth = maxWidth;
        const maxImageHeight = 90;
        const ratio = Math.min(maxImageWidth / converted.width, maxImageHeight / converted.height);
        const imageWidth = Math.max(20, converted.width * ratio);
        const imageHeight = Math.max(20, converted.height * ratio);
        const requiredHeight = captionHeight + imageHeight + 6;
        if (y + requiredHeight > 285) {
          doc.addPage();
          y = 12;
        }

        doc.text(captionLines, margin, y);
        y += captionHeight + 2;

        try {
          doc.addImage(converted.dataUrl, "JPEG", margin, y, imageWidth, imageHeight);
          y += imageHeight + 4;
        } catch {
          addBlock(`Photo ${i + 1}`, "Unable to embed image in PDF.");
        }
      }

      const fileName = `incident-report-${incident.id}.pdf`;
      try {
        downloadPdfBlob(fileName, doc.output("blob"));
      } catch {
        downloadIncidentPdfFallback(incident);
      }
    }

    function renderAdvisory() {
      const from = fromSelect.value;
      const to = toSelect.value;
      const text = document.getElementById("advisoryText");
      const list = document.getElementById("advisoryFaults");

      if (!from || !to || from === to) {
        text.textContent = "Please select a valid FROM and TO route pair.";
        list.innerHTML = "";
        return;
      }

      const routeIncidents = db.incidents.filter((x) => x.routeFrom === from && x.routeTo === to);
      text.textContent = `Route: ${from} -> ${to}. Reports analyzed: ${routeIncidents.length}`;

      const faultCount = {};
      routeIncidents.forEach((x) => {
        const faults = Array.isArray(x.faultTypes) && x.faultTypes.length ? x.faultTypes : (x.faultType ? [x.faultType] : []);
        faults.forEach((fault) => {
          faultCount[fault] = (faultCount[fault] || 0) + 1;
        });
      });
      const ranked = Object.entries(faultCount).sort((a, b) => b[1] - a[1]).slice(0, 3);

      if (!ranked.length) {
        list.innerHTML = '<div class="item">No route-specific faults yet. Submit incident reports to train advisory.</div>';
        return;
      }

      list.innerHTML = ranked.map(([fault, count]) => {
        const spareSet = new Set();
        const matchKey = findCatalogFaultKey(fault);
        if (matchKey && db.faultCatalog[matchKey]) {
          (db.faultCatalog[matchKey].spares || []).forEach((sp) => spareSet.add(sp));
        }

        // Fallback for older incidents or renamed fault labels: use saved auto-spares from matching route incidents.
        routeIncidents.forEach((x) => {
          const faults = Array.isArray(x.faultTypes) && x.faultTypes.length ? x.faultTypes : (x.faultType ? [x.faultType] : []);
          const hasFault = faults.some((f) => normalizeKey(f) === normalizeKey(fault));
          if (!hasFault) return;
          resolveIncidentSpares(x).forEach((sp) => spareSet.add(sp));
        });

        const spares = Array.from(spareSet);
        return `<div class="item"><strong>${fault}</strong> (recurring count: ${count})<br/>Recommended spares: ${spares.length ? spares.join(", ") : "No spares mapped in catalog yet."}</div>`;
      }).join("");
    }

    function haversineKm(lat1, lon1, lat2, lon2) {
      const toRad = (v) => v * Math.PI / 180;
      const R = 6371;
      const dLat = toRad(lat2 - lat1);
      const dLon = toRad(lon2 - lon1);
      const a = Math.sin(dLat / 2) ** 2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
      return 2 * R * Math.asin(Math.sqrt(a));
    }

    const map = L.map("map").setView([28.6139, 77.2090], 7);
    L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
      attribution: "&copy; OpenStreetMap contributors"
    }).addTo(map);

    let userMarker = null;
    const incidentMarkers = L.layerGroup().addTo(map);
    const serviceMarkers = L.layerGroup().addTo(map);

    function markerColor(type) {
      if (type === "army_det" || type === "military_recovery") return "#2ad35b";
      if (type === "civil_repair") return "#ffe652";
      if (type === "civil_recovery") return "#5aa8ff";
      return "#ff4e4e";
    }

    function addCircleMarker(lat, lon, color, text) {
      return L.circleMarker([lat, lon], {
        radius: 8,
        color,
        fillColor: color,
        fillOpacity: 0.8,
        weight: 2
      }).bindPopup(text);
    }

    function renderServicesAndProximity() {
      serviceMarkers.clearLayers();
      incidentMarkers.clearLayers();
      const list = document.getElementById("serviceList");

      const validServices = db.services
        .map((s) => ({ ...s, lat: Number(s.lat), lon: Number(s.lon) }))
        .filter((s) => !Number.isNaN(s.lat) && !Number.isNaN(s.lon));

      // Always show all saved service locations on the map.
      validServices.forEach((s) => {
        addCircleMarker(
          s.lat,
          s.lon,
          markerColor(s.type),
          `${s.name}<br/>POC: ${s.pocName || "Duty Officer"}<br/>Phone: ${s.phone || s.contact || "-"}<br/>Address: ${s.address || "-"}<br/>Lat/Lon: ${s.lat}, ${s.lon}`
        ).addTo(serviceMarkers);
      });

      const hasCurrentCoords =
        state.currentLat !== null &&
        state.currentLon !== null &&
        !Number.isNaN(Number(state.currentLat)) &&
        !Number.isNaN(Number(state.currentLon));
      const referenceIncident = [...db.incidents]
        .reverse()
        .find((x) => x.lat !== null && x.lon !== null && !Number.isNaN(Number(x.lat)) && !Number.isNaN(Number(x.lon)));

      if (!hasCurrentCoords && !referenceIncident) {
        const greenServices = validServices.filter((s) => s.type === "army_det" || s.type === "military_recovery");
        const yellowServices = validServices.filter((s) => s.type === "civil_repair");
        const blueServices = validServices.filter((s) => s.type === "civil_recovery");

        const renderServiceCards = (services) => {
          if (!services.length) return '<div class="item">No saved resources in this group.</div>';
          return services.map((s) => {
            const kind = s.type.replace("_", " ").toUpperCase();
            return `<div class="item"><strong>${kind}</strong><br/>Org Name: ${s.name}<br/>Point of Contact: ${s.pocName || "Duty Officer"}<br/>Phone: ${s.phone || s.contact || "-"}<br/>Address: ${s.address || "-"}<br/>Lat/Lon: ${s.lat}, ${s.lon}</div>`;
          }).join("");
        };

        list.innerHTML = `<div class="item">Showing all saved resources on map. Submit an incident with valid location to see the 20 km proximity grouping.</div>
          <div class="prox-section-title">Saved Service Resources</div>
          <div class="prox-grid">
            <div class="prox-block prox-green">
              <h3>Army Det / Military Recovery</h3>
              ${renderServiceCards(greenServices)}
            </div>
            <div class="prox-block prox-yellow">
              <h3>Civil Repair</h3>
              ${renderServiceCards(yellowServices)}
            </div>
            <div class="prox-block prox-blue">
              <h3>Civil Recovery</h3>
              ${renderServiceCards(blueServices)}
            </div>
          </div>`;
        return;
      }

      const refLat = hasCurrentCoords ? Number(state.currentLat) : Number(referenceIncident.lat);
      const refLon = hasCurrentCoords ? Number(state.currentLon) : Number(referenceIncident.lon);

      const nearbyServices = validServices
        .map((s) => ({ ...s, distance: haversineKm(refLat, refLon, s.lat, s.lon) }))
        .filter((s) => s.distance <= 20)
        .sort((a, b) => a.distance - b.distance);

      const nearbyIncidents = db.incidents
        .map((x) => ({ ...x, distance: haversineKm(refLat, refLon, Number(x.lat), Number(x.lon)) }))
        .filter((x) => x.lat !== null && x.lon !== null && x.distance <= 20)
        .sort((a, b) => a.distance - b.distance);

      nearbyIncidents.forEach((inc) => {
        const faultList = Array.isArray(inc.faultTypes) && inc.faultTypes.length ? inc.faultTypes : [inc.faultType].filter(Boolean);
        addCircleMarker(
          Number(inc.lat),
          Number(inc.lon),
          markerColor("incident"),
          `Incident: ${inc.vehNo || "-"}<br/>Fault: ${faultList.join(", ") || "-"}<br/>Address: ${inc.address || inc.routeFrom || "-"}<br/>Lat/Lon: ${Number(inc.lat).toFixed(6)}, ${Number(inc.lon).toFixed(6)}`
        ).addTo(incidentMarkers);
      });

      const greenServices = nearbyServices.filter((s) => s.type === "army_det" || s.type === "military_recovery");
      const yellowServices = nearbyServices.filter((s) => s.type === "civil_repair");
      const blueServices = nearbyServices.filter((s) => s.type === "civil_recovery");

      const renderServiceCards = (services) => {
        if (!services.length) return '<div class="item">No resources in this group within 20 km.</div>';
        return services.map((s) => {
          const kind = s.type.replace("_", " ").toUpperCase();
          return `<div class="item"><strong>${kind}</strong><br/>Org Name: ${s.name}<br/>Point of Contact: ${s.pocName || "Duty Officer"}<br/>Phone: ${s.phone || s.contact || "-"}<br/>Address: ${s.address || "-"}<br/>Lat/Lon: ${s.lat}, ${s.lon}<br/>Distance: ${s.distance.toFixed(2)} km</div>`;
        }).join("");
      };
      const incidentItems = nearbyIncidents.map((inc) => {
        const faultList = Array.isArray(inc.faultTypes) && inc.faultTypes.length ? inc.faultTypes : [inc.faultType].filter(Boolean);
        return `<div class="item"><strong>INCIDENT</strong><br/>Vehicle: ${inc.vehNo || "Unknown Vehicle"}<br/>Fault: ${faultList.join(", ") || "-"}<br/>Address: ${inc.address || inc.routeFrom || "-"}<br/>Lat/Lon: ${Number(inc.lat).toFixed(6)}, ${Number(inc.lon).toFixed(6)}<br/>Date/Time: ${inc.date || "-"} ${inc.time || ""}<br/>Distance: ${inc.distance.toFixed(2)} km</div>`;
      });
      const serviceSection = `<div class="prox-section-title">Service Resources (within 20 km)</div>
        <div class="prox-grid">
          <div class="prox-block prox-green">
            <h3>Army Det / Military Recovery</h3>
            ${renderServiceCards(greenServices)}
          </div>
          <div class="prox-block prox-yellow">
            <h3>Civil Repair</h3>
            ${renderServiceCards(yellowServices)}
          </div>
          <div class="prox-block prox-blue">
            <h3>Civil Recovery</h3>
            ${renderServiceCards(blueServices)}
          </div>
        </div>`;
      const incidentSection = incidentItems.length
        ? `<div class="prox-section-title">Nearby Incidents (within 20 km)</div>${incidentItems.join("")}`
        : '<div class="item">No nearby incidents found within 20 km.</div>';
      list.innerHTML = `${serviceSection}${incidentSection}`;
    }

    function setCurrentCoords(lat, lon) {
      state.currentLat = Number(lat);
      state.currentLon = Number(lon);
      state.locationDetected = true;
      document.getElementById("autoLat").value = state.currentLat.toFixed(6);
      document.getElementById("autoLon").value = state.currentLon.toFixed(6);
      document.getElementById("manualLat").value = state.currentLat.toFixed(6);
      document.getElementById("manualLon").value = state.currentLon.toFixed(6);
      setSpeedButtons();
      setIncidentCoords(state.currentLat, state.currentLon);

      if (!userMarker) {
        userMarker = L.circleMarker([state.currentLat, state.currentLon], {
          radius: 9,
          color: "#ffffff",
          fillColor: "#ff4e4e",
          fillOpacity: 0.95,
          weight: 2
        }).addTo(map).bindPopup("Current user location");
      } else {
        userMarker.setLatLng([state.currentLat, state.currentLon]);
      }
      map.setView([state.currentLat, state.currentLon], 11);
      renderServicesAndProximity();
    }

    document.getElementById("detectBtn").addEventListener("click", () => {
      const msg = document.getElementById("coordMsg");
      if (!navigator.geolocation) {
        msg.textContent = "Geolocation not supported by this browser.";
        return;
      }
      navigator.geolocation.getCurrentPosition(
        (pos) => {
          setCurrentCoords(pos.coords.latitude, pos.coords.longitude);
          const accuracy = Number(pos.coords.accuracy);
          msg.textContent = `Location detected and registered.${Number.isFinite(accuracy) ? ` Accuracy: ~${Math.round(accuracy)} m` : ""}`;
        },
        () => {
          msg.textContent = "Unable to detect location. Use manual lat/lon fields.";
        },
        geoOptions
      );
    });

    document.getElementById("registerCoordBtn").addEventListener("click", () => {
      const lat = parseFloat(document.getElementById("manualLat").value);
      const lon = parseFloat(document.getElementById("manualLon").value);
      const msg = document.getElementById("coordMsg");
      if (Number.isNaN(lat) || Number.isNaN(lon)) {
        msg.textContent = "Please enter valid numeric latitude and longitude.";
        return;
      }
      setCurrentCoords(lat, lon);
      msg.textContent = "Manual coordinates registered.";
    });

    const vehTypeSelect = document.getElementById("vehType");
    const vehTypeOtherInput = document.getElementById("vehTypeOther");
    const incidentLatInput = document.getElementById("incidentLat");
    const incidentLonInput = document.getElementById("incidentLon");
    const incidentLocationMsg = document.getElementById("incidentLocationMsg");

    vehTypeSelect.addEventListener("change", () => {
      const isAnyOther = vehTypeSelect.value === "any_other";
      vehTypeOtherInput.classList.toggle("hidden", !isAnyOther);
      vehTypeOtherInput.required = isAnyOther;
      if (!isAnyOther) vehTypeOtherInput.value = "";
    });

    function setIncidentCoords(lat, lon) {
      const latNum = Number(lat);
      const lonNum = Number(lon);
      if (Number.isNaN(latNum) || Number.isNaN(lonNum)) return;
      incidentLatInput.value = latNum.toFixed(6);
      incidentLonInput.value = lonNum.toFixed(6);
    }

    const geoOptions = {
      enableHighAccuracy: true,
      maximumAge: 0,
      timeout: 15000
    };

    function detectIncidentCoords(messageEl) {
      if (!navigator.geolocation) {
        if (messageEl) messageEl.textContent = "Geolocation not supported by this browser.";
        return;
      }
      navigator.geolocation.getCurrentPosition(
        (pos) => {
          setIncidentCoords(pos.coords.latitude, pos.coords.longitude);
          const accuracy = Number(pos.coords.accuracy);
          if (messageEl) messageEl.textContent = `Incident location detected from device.${Number.isFinite(accuracy) ? ` Accuracy: ~${Math.round(accuracy)} m` : ""}`;
        },
        () => {
          if (messageEl) messageEl.textContent = "Unable to detect location. Enter incident latitude/longitude manually.";
        },
        geoOptions
      );
    }

    document.getElementById("incidentDetectBtn").addEventListener("click", () => {
      detectIncidentCoords(incidentLocationMsg);
    });

    const featureInput = document.getElementById("featureInput");
    const faultChips = document.getElementById("faultChips");
    const otherCategoryWrap = document.getElementById("otherCategoryWrap");
    const otherCategoryText = document.getElementById("otherCategoryText");
    const otherSubCategoryWrap = document.getElementById("otherSubCategoryWrap");
    const otherSubCategoryText = document.getElementById("otherSubCategoryText");
    const otherFeatureWrap = document.getElementById("otherFeatureWrap");
    const otherFeatureText = document.getElementById("otherFeatureText");

    function getSelectedFeatureValues() {
      return Array.from(featureInput.querySelectorAll('input[type="checkbox"]:checked'))
        .map((opt) => opt.value)
        .filter(Boolean);
    }

    document.getElementById("addOtherFeatureBtn").addEventListener("click", () => {
      otherFeatureWrap.classList.toggle("hidden");
      if (!otherFeatureWrap.classList.contains("hidden")) otherFeatureText.focus();
    });

    document.getElementById("addOtherCategoryBtn").addEventListener("click", () => {
      otherCategoryWrap.classList.toggle("hidden");
      if (!otherCategoryWrap.classList.contains("hidden")) otherCategoryText.focus();
    });

    function addCustomCategory() {
      const raw = otherCategoryText.value.trim();
      if (!raw) return;
      const items = raw.split(",").map((x) => x.trim()).filter(Boolean);
      items.forEach((item) => {
        if (!state.customCategories.includes(item)) state.customCategories.push(item);
      });
      loadFaultCategoryOptions();
      if (items[0]) {
        faultCategorySelect.value = items[0];
        loadFaultSubCategoryOptions();
      }
      otherCategoryText.value = "";
      document.getElementById("incidentMsg").textContent = "";
    }

    document.getElementById("saveOtherCategoryBtn").addEventListener("click", addCustomCategory);
    otherCategoryText.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addCustomCategory();
      }
    });

    document.getElementById("addOtherSubCategoryBtn").addEventListener("click", () => {
      otherSubCategoryWrap.classList.toggle("hidden");
      if (!otherSubCategoryWrap.classList.contains("hidden")) otherSubCategoryText.focus();
    });

    function addCustomSubCategory() {
      const category = faultCategorySelect.value;
      const raw = otherSubCategoryText.value.trim();
      if (!category) {
        document.getElementById("incidentMsg").textContent = "Choose Fault Category before adding other sub-category.";
        return;
      }
      if (!raw) return;
      const items = raw.split(",").map((x) => x.trim()).filter(Boolean);
      if (!state.customSubCategoriesByCategory[category]) state.customSubCategoriesByCategory[category] = [];
      items.forEach((item) => {
        if (!state.customSubCategoriesByCategory[category].includes(item)) {
          state.customSubCategoriesByCategory[category].push(item);
        }
      });
      loadFaultSubCategoryOptions();
      if (items[0]) {
        faultTypeSelect.value = items[0];
        loadFeatureOptions();
      }
      otherSubCategoryText.value = "";
      document.getElementById("incidentMsg").textContent = "";
    }

    document.getElementById("saveOtherSubCategoryBtn").addEventListener("click", addCustomSubCategory);
    otherSubCategoryText.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addCustomSubCategory();
      }
    });

    function addCustomFeature() {
      const selectedFault = faultTypeSelect.value;
      const customFeature = otherFeatureText.value.trim();
      if (!selectedFault) {
        document.getElementById("incidentMsg").textContent = "Choose Fault Sub-Category before adding other feature.";
        return;
      }
      if (!customFeature) return;

      if (!state.customFeaturesByFault[selectedFault]) state.customFeaturesByFault[selectedFault] = [];
      const customItems = customFeature.split(",").map((x) => x.trim()).filter(Boolean);
      customItems.forEach((item) => {
        if (!state.customFeaturesByFault[selectedFault].includes(item)) {
          state.customFeaturesByFault[selectedFault].push(item);
        }
      });
      loadFeatureOptions();
      Array.from(featureInput.querySelectorAll('input[type="checkbox"]')).forEach((opt) => {
        if (customItems.includes(opt.value)) opt.checked = true;
      });
      otherFeatureText.value = "";
      document.getElementById("incidentMsg").textContent = "";
    }

    document.getElementById("saveOtherFeatureBtn").addEventListener("click", addCustomFeature);
    otherFeatureText.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        addCustomFeature();
      }
    });

    function renderFaultChips() {
      faultChips.innerHTML = state.selectedFaultRows
        .map((row, i) => {
          const features = row.features.length ? row.features.join(", ") : "No features selected";
          return `<span class="chip">${row.faultType}: ${features} <button type="button" class="remove-chip-btn" data-idx="${i}">x</button></span>`;
        })
        .join("");
      faultChips.querySelectorAll("button").forEach((btn) => {
        btn.addEventListener("click", () => {
          state.selectedFaultRows.splice(Number(btn.dataset.idx), 1);
          renderFaultChips();
        });
      });
    }

    document.getElementById("addFaultBtn").addEventListener("click", () => {
      const selectedFault = faultTypeSelect.value;
      if (!selectedFault) return;
      const selectedFeatures = getSelectedFeatureValues();
      if (!selectedFeatures.length) {
        document.getElementById("incidentMsg").textContent = "Select at least one Visible Feature before adding fault.";
        return;
      }
      const newRow = { faultType: selectedFault, features: selectedFeatures };
      const key = `${newRow.faultType}::${newRow.features.join("|")}`;
      const exists = state.selectedFaultRows.some((row) => `${row.faultType}::${row.features.join("|")}` === key);
      if (!exists) state.selectedFaultRows.push(newRow);
      document.getElementById("incidentMsg").textContent = "";
      featureInput.querySelectorAll('input[type="checkbox"]').forEach((opt) => {
        opt.checked = false;
      });
      renderFaultChips();
    });

    const photoInput = document.getElementById("faultPhoto");
    const openCameraBtn = document.getElementById("openCameraBtn");
    const captureCameraBtn = document.getElementById("captureCameraBtn");
    const closeCameraBtn = document.getElementById("closeCameraBtn");
    const downloadIncidentPdfBtn = document.getElementById("downloadIncidentPdfBtn");
    const cameraPreview = document.getElementById("cameraPreview");
    const cameraCanvas = document.getElementById("cameraCanvas");
    const photoList = document.getElementById("photoList");
    const MAX_PHOTOS = 3;
    let incidentPhotos = [];
    let cameraStream = null;

    function renderPhotoList() {
      if (!incidentPhotos.length) {
        photoList.innerHTML = "";
        return;
      }
      photoList.innerHTML = incidentPhotos.map((photo, i) => `
        <div class="item">
          <img src="${photo.dataUrl}" alt="Fault photo ${i + 1}" class="photo-preview" />
          <div class="three mt-8">
            <div>
              <label>Shot type</label>
              <select data-photo-shot="${i}">
                <option value="">Select shot type</option>
                <option ${photo.shotType === "Close-up" ? "selected" : ""}>Close-up</option>
                <option ${photo.shotType === "Medium" ? "selected" : ""}>Medium</option>
                <option ${photo.shotType === "Wide" ? "selected" : ""}>Wide</option>
              </select>
            </div>
            <div>
              <label>View angle</label>
              <select data-photo-angle="${i}">
                <option value="">Select view angle</option>
                <option ${photo.viewAngle === "Front" ? "selected" : ""}>Front</option>
                <option ${photo.viewAngle === "Rear" ? "selected" : ""}>Rear</option>
                <option ${photo.viewAngle === "Left" ? "selected" : ""}>Left</option>
                <option ${photo.viewAngle === "Right" ? "selected" : ""}>Right</option>
                <option ${photo.viewAngle === "Underbody" ? "selected" : ""}>Underbody</option>
                <option ${photo.viewAngle === "Dashboard" ? "selected" : ""}>Dashboard</option>
                <option ${photo.viewAngle === "Engine bay" ? "selected" : ""}>Engine bay</option>
              </select>
            </div>
            <div>
              <label>Evidence in photo?</label>
              <select data-photo-evidence="${i}">
                <option value="">Select evidence</option>
                <option ${photo.evidence === "Yes" ? "selected" : ""}>Yes</option>
                <option ${photo.evidence === "No" ? "selected" : ""}>No</option>
              </select>
            </div>
          </div>
          <div class="stack">
            <button type="button" class="btn btn-red" data-photo-remove="${i}">Remove Photo</button>
          </div>
        </div>
      `).join("");

      photoList.querySelectorAll("select[data-photo-shot]").forEach((el) => {
        el.addEventListener("change", () => {
          incidentPhotos[Number(el.dataset.photoShot)].shotType = el.value;
        });
      });
      photoList.querySelectorAll("select[data-photo-angle]").forEach((el) => {
        el.addEventListener("change", () => {
          incidentPhotos[Number(el.dataset.photoAngle)].viewAngle = el.value;
        });
      });
      photoList.querySelectorAll("select[data-photo-evidence]").forEach((el) => {
        el.addEventListener("change", () => {
          incidentPhotos[Number(el.dataset.photoEvidence)].evidence = el.value;
        });
      });
      photoList.querySelectorAll("button[data-photo-remove]").forEach((btn) => {
        btn.addEventListener("click", () => {
          incidentPhotos.splice(Number(btn.dataset.photoRemove), 1);
          renderPhotoList();
        });
      });
    }

    function addPhotoEntry(dataUrl) {
      if (incidentPhotos.length >= MAX_PHOTOS) {
        document.getElementById("incidentMsg").textContent = `Maximum ${MAX_PHOTOS} photos allowed.`;
        return false;
      }
      incidentPhotos.push({
        dataUrl,
        shotType: "",
        viewAngle: "",
        evidence: ""
      });
      document.getElementById("incidentMsg").textContent = "";
      renderPhotoList();
      return true;
    }

    function stopCameraStream() {
      if (cameraStream) {
        cameraStream.getTracks().forEach((track) => track.stop());
        cameraStream = null;
      }
      cameraPreview.srcObject = null;
      cameraPreview.classList.add("hidden");
      captureCameraBtn.classList.add("hidden");
      closeCameraBtn.classList.add("hidden");
    }

    openCameraBtn.addEventListener("click", async () => {
      const msg = document.getElementById("incidentMsg");
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
        msg.textContent = "Camera API not supported in this browser. Use file upload.";
        return;
      }
      try {
        stopCameraStream();
        cameraStream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" } },
          audio: false
        });
        cameraPreview.srcObject = cameraStream;
        cameraPreview.classList.remove("hidden");
        captureCameraBtn.classList.remove("hidden");
        closeCameraBtn.classList.remove("hidden");
        msg.textContent = "";
      } catch {
        msg.textContent = "Unable to access camera. Allow camera permission or use file upload.";
      }
    });

    captureCameraBtn.addEventListener("click", () => {
      if (!cameraStream) return;
      if (incidentPhotos.length >= MAX_PHOTOS) {
        document.getElementById("incidentMsg").textContent = `Maximum ${MAX_PHOTOS} photos allowed.`;
        stopCameraStream();
        return;
      }
      const width = cameraPreview.videoWidth || 1280;
      const height = cameraPreview.videoHeight || 720;
      cameraCanvas.width = width;
      cameraCanvas.height = height;
      const ctx = cameraCanvas.getContext("2d");
      if (!ctx) return;
      ctx.drawImage(cameraPreview, 0, 0, width, height);
      addPhotoEntry(cameraCanvas.toDataURL("image/jpeg", 0.92));
      stopCameraStream();
    });

    closeCameraBtn.addEventListener("click", () => {
      stopCameraStream();
    });

    window.addEventListener("beforeunload", stopCameraStream);

    photoInput.addEventListener("change", () => {
      const files = Array.from(photoInput.files || []);
      if (!files.length) return;
      stopCameraStream();
      const remainingSlots = Math.max(0, MAX_PHOTOS - incidentPhotos.length);
      if (!remainingSlots) {
        document.getElementById("incidentMsg").textContent = `Maximum ${MAX_PHOTOS} photos allowed.`;
        photoInput.value = "";
        return;
      }
      files.slice(0, remainingSlots).forEach((file) => {
        const reader = new FileReader();
        reader.onload = () => {
          addPhotoEntry(String(reader.result || ""));
        };
        reader.readAsDataURL(file);
      });
      if (files.length > remainingSlots) {
        document.getElementById("incidentMsg").textContent = `Only ${MAX_PHOTOS} photos are allowed. Extra photos were ignored.`;
      }
      photoInput.value = "";
    });

    downloadIncidentPdfBtn.addEventListener("click", async () => {
      if (!lastSubmittedIncident) return;
      await downloadIncidentPdf(lastSubmittedIncident);
    });

    document.getElementById("incidentForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const vehNo = document.getElementById("vehNo").value.trim();
      const vehTypeSelected = vehTypeSelect.value;
      const vehTypeOther = vehTypeOtherInput.value.trim();
      const vehType = vehTypeSelected === "any_other" ? vehTypeOther : vehTypeSelected;
      const odometerRaw = document.getElementById("odometerKm").value;
      const odometerKm = odometerRaw === "" ? null : Number(odometerRaw);
      const loadCondition = document.getElementById("loadCondition").value;
      const severityLevel = document.getElementById("severityLevel").value;
      const roadType = document.getElementById("roadType").value;
      const speedBeforeIssue = document.getElementById("speedBeforeIssue").value;
      const driverConfidence = document.getElementById("driverConfidence").value;
      const faultCategory = faultCategorySelect.value;
      const incidentLatRaw = incidentLatInput.value.trim();
      const incidentLonRaw = incidentLonInput.value.trim();
      const routeFrom = fromSelect.value;
      const routeTo = toSelect.value;
      const date = document.getElementById("faultDate").value;
      const time = document.getElementById("faultTime").value;
      const msg = document.getElementById("incidentMsg");
      const incidentLat = incidentLatRaw === "" ? null : Number(incidentLatRaw);
      const incidentLon = incidentLonRaw === "" ? null : Number(incidentLonRaw);

      if (!state.selectedFaultRows.length && faultTypeSelect.value) {
        const selectedFeatures = getSelectedFeatureValues();
        if (!selectedFeatures.length) {
          msg.textContent = "Select at least one Visible Feature and click Add Fault.";
          return;
        }
        state.selectedFaultRows.push({
          faultType: faultTypeSelect.value,
          features: selectedFeatures
        });
        renderFaultChips();
      }

      if (!vehNo || !vehType || !faultCategory || !loadCondition || !severityLevel || !roadType || !speedBeforeIssue || !driverConfidence || !state.selectedFaultRows.length) {
        msg.textContent = "Vehicle No, Vehicle Type, Load Condition, Severity, Road Type, Speed just before issue, Driver confidence, Fault Category and at least one Fault Sub-Category are required.";
        return;
      }
      if (incidentLatRaw === "" || incidentLonRaw === "" || Number.isNaN(incidentLat) || Number.isNaN(incidentLon)) {
        msg.textContent = "Please provide valid incident latitude and longitude (auto-detect or manual entry).";
        return;
      }
      const incompletePhotoIndex = incidentPhotos.findIndex((p) => !p.shotType || !p.viewAngle || !p.evidence);
      if (incompletePhotoIndex >= 0) {
        msg.textContent = `Photo ${incompletePhotoIndex + 1}: select Shot type, View angle and Evidence in photo.`;
        return;
      }
      const noEvidencePhotoIndex = incidentPhotos.findIndex((p) => p.evidence === "No");
      if (noEvidencePhotoIndex >= 0) {
        msg.textContent = `Photo ${noEvidencePhotoIndex + 1}: evidence is marked No. Please retake that photo.`;
        return;
      }

      const faultTypes = [...new Set(state.selectedFaultRows.map((row) => row.faultType))];
      const features = [...new Set(state.selectedFaultRows.flatMap((row) => row.features))];
      const autoRemedyBundle = buildAutoRemedyBundle(faultTypes);

      const incident = {
        id: Date.now(),
        user: loggedUser,
        vehNo,
        vehType,
        odometerKm,
        loadCondition,
        severityLevel,
        roadType,
        speedBeforeIssue,
        driverConfidence,
        faultCategory,
        date,
        time,
        faultType: faultTypes[0],
        faultTypes,
        features,
        faultRows: state.selectedFaultRows.map((row) => ({ faultType: row.faultType, features: [...row.features] })),
        autoRemedies: autoRemedyBundle.remedies,
        autoSpares: autoRemedyBundle.spares,
        photos: incidentPhotos.map((p) => ({ ...p })),
        photoDataUrl: incidentPhotos[0]?.dataUrl || "",
        photoShotType: incidentPhotos[0]?.shotType || null,
        photoViewAngle: incidentPhotos[0]?.viewAngle || null,
        photoEvidence: incidentPhotos[0]?.evidence || null,
        routeFrom,
        routeTo,
        lat: incidentLat,
        lon: incidentLon
      };

      db.incidents.push(incident);
      saveDB();
      lastSubmittedIncident = incident;
      downloadIncidentPdfBtn.classList.remove("hidden");
      document.getElementById("incidentPdfLink").classList.add("hidden");
      renderAutoRemedy(autoRemedyBundle);
      document.getElementById("remedyText").innerHTML = autoRemedyBundle.remedies.length
        ? autoRemedyBundle.remedies.map((line) => `<div>${line}</div>`).join("")
        : "No remedy generated.";
      document.getElementById("sparesList").innerHTML = autoRemedyBundle.spares.length
        ? autoRemedyBundle.spares.map((s) => `<div class="item">${s}</div>`).join("")
        : '<div class="item">No spares identified from current catalog mapping.</div>';
      let photoWarnings = [];
      try {
        const apiRes = await apiFetch("/api/incidents", {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            ...incident,
            lat: incident.lat === null || incident.lat === undefined ? null : await encryptCoordinate(incident.lat),
            lon: incident.lon === null || incident.lon === undefined ? null : await encryptCoordinate(incident.lon)
          })
        });
        if (!apiRes.ok) {
          const errData = await apiRes.json().catch(() => ({}));
          throw new Error(errData.error || "Server rejected incident");
        }
        const apiData = await apiRes.json().catch(() => ({}));
        if (Array.isArray(apiData.photoUploadErrors)) {
          photoWarnings = apiData.photoUploadErrors.filter(Boolean);
        }
      } catch (err) {
        await downloadIncidentPdf(incident);
        msg.textContent = `Incident saved locally. Remedies and PDF generated, but server sync failed: ${err.message || "unknown error"}. If it did not download, tap Open PDF.`;
        return;
      }
      if (photoWarnings.length) {
        msg.textContent = `Incident saved to database. Remedies generated, but some photos failed to upload: ${photoWarnings.join(" | ")}. If the PDF did not download, tap Open PDF.`;
      } else {
        msg.textContent = "Incident saved to database. Remedies, spares and PDF generated. If it did not download, tap Open PDF.";
      }
      await downloadIncidentPdf(incident);

      if (incident.lat !== null && incident.lon !== null) {
        addCircleMarker(incident.lat, incident.lon, markerColor("incident"), `Incident: ${incident.vehNo}<br/>${incident.faultTypes.join(", ")}`).addTo(incidentMarkers);
      }

      document.getElementById("incidentForm").reset();
      vehTypeOtherInput.classList.add("hidden");
      vehTypeOtherInput.required = false;
      incidentLocationMsg.textContent = "";
      if (state.currentLat !== null && state.currentLon !== null) {
        setIncidentCoords(state.currentLat, state.currentLon);
      }
      state.selectedFaultRows = [];
      renderFaultChips();
      stopCameraStream();
      incidentPhotos = [];
      renderPhotoList();
      loadFaultCategoryOptions();
      loadRemedyFaultOptions();
      renderAdvisory();
      renderServicesAndProximity();
    });

    if (state.currentLat !== null && state.currentLon !== null) {
      setIncidentCoords(state.currentLat, state.currentLon);
    }

    document.getElementById("getRemedyBtn").addEventListener("click", () => {
      const fault = document.getElementById("remedyFault").value;
      const text = document.getElementById("remedyText");
      const list = document.getElementById("sparesList");
      if (!fault) {
        text.textContent = "Please choose a valid fault.";
        list.innerHTML = "";
        return;
      }
      const matchKey = findCatalogFaultKey(fault);
      const info = matchKey && db.faultCatalog[matchKey] ? db.faultCatalog[matchKey] : inferFaultRemedy(fault);
      text.textContent = info.remedy;
      const spares = Array.isArray(info.spares) ? info.spares : [];
      list.innerHTML = spares.length
        ? spares.map((s) => `<div class="item">${s}</div>`).join("")
        : '<div class="item">No spares identified from current catalog mapping.</div>';
    });

    function loadExistingIncidents() {
      incidentMarkers.clearLayers();
      db.incidents.forEach((incident) => {
        if (incident.lat !== null && incident.lon !== null) {
          const faultList = Array.isArray(incident.faultTypes) && incident.faultTypes.length ? incident.faultTypes : [incident.faultType].filter(Boolean);
          addCircleMarker(incident.lat, incident.lon, markerColor("incident"), `Incident: ${incident.vehNo}<br/>${faultList.join(", ")}`).addTo(incidentMarkers);
        }
      });
    }

    async function bootstrapFromServer() {
      try {
        await loadDbFromServer();
      } catch {
        document.getElementById("incidentMsg").textContent = "Server sync failed. Using local cached data.";
      }
      loadRouteOptions();
      loadFaultCategoryOptions();
      loadRemedyFaultOptions();
      loadExistingIncidents();
      renderServicesAndProximity();
      renderSpeedLogs();
    }

    bootstrapFromServer();
