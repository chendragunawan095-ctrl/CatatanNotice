const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_notice_123";
const BOB_UID = "bob_notice_456";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

function validNoticePayload(uid, overrides = {}) {
  const now = new Date(Date.now() - 2000);
  return {
    userId: uid,
    title: "Pengecekan panel listrik lantai 2",
    description: "Ditemukan indikator tegangan berkedip saat inspeksi pagi.",
    category: "OPERASIONAL",
    priority: "TINGGI",
    status: "BARU",
    source: "Gedung Utama",
    followUpNote: "",
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

function validActivityPayload(uid, noticeId, overrides = {}) {
  return {
    userId: uid,
    noticeId,
    action: "DIBUAT",
    summary: "Notice baru dicatat.",
    createdAt: new Date(Date.now() - 1000),
    ...overrides,
  };
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

test("Unauthenticated user: cannot list, get, create, or delete notices", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  const ref = unauthDb.collection("users").doc(ALICE_UID).collection("notices");

  await assertFails(ref.get());
  await assertFails(ref.doc("notice_1").get());
  await assertFails(ref.doc("notice_1").set(validNoticePayload(ALICE_UID)));
  await assertFails(ref.doc("notice_1").delete());
});

test("Owner: can create, list, get, update, and delete own notices", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const col = aliceDb.collection("users").doc(ALICE_UID).collection("notices");

  // Empty collection list query must succeed (no resource.data check in allow list)
  await assertSucceeds(col.get());

  // Create without optional dueDateMillis and without @DocumentId 'id'
  const created = new Date(Date.now() - 10000);
  await assertSucceeds(
    col.doc("notice_1").set(
      validNoticePayload(ALICE_UID, {
        createdAt: created,
        updatedAt: created,
      })
    )
  );

  // Create with optional dueDateMillis
  await assertSucceeds(
    col.doc("notice_2").set(
      validNoticePayload(ALICE_UID, {
        title: "Koordinasi jadwal shift malam",
        category: "KOORDINASI",
        priority: "SEDANG",
        dueDateMillis: Date.now() + 86400000,
        createdAt: created,
        updatedAt: created,
      })
    )
  );

  await assertSucceeds(col.get());
  await assertSucceeds(col.doc("notice_1").get());

  // Partial update: status + followUpNote + updatedAt
  await assertSucceeds(
    col.doc("notice_1").update({
      status: "DIPROSES",
      followUpNote: "Teknisi sudah dihubungi",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Full edit update preserving userId and createdAt
  await assertSucceeds(
    col.doc("notice_1").update({
      title: "Pengecekan panel listrik lantai 2 (revisi)",
      description: "Sudah dipasang label peringatan sementara.",
      category: "KEAMANAN",
      priority: "TINGGI",
      status: "SELESAI",
      source: "Lantai 2",
      followUpNote: "Selesai diperbaiki",
      updatedAt: new Date(Date.now() - 500),
    })
  );

  await assertSucceeds(col.doc("notice_1").delete());
});

test("Security bounds: reject cross-user access, ghost fields, id field, and invalid values", async () => {
  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    await ctx
      .firestore()
      .collection("users")
      .doc(BOB_UID)
      .collection("notices")
      .doc("bob_notice_1")
      .set(validNoticePayload(BOB_UID));
  });

  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const aliceCol = aliceDb
    .collection("users")
    .doc(ALICE_UID)
    .collection("notices");
  const bobCol = aliceDb
    .collection("users")
    .doc(BOB_UID)
    .collection("notices");

  // Cross-user isolation
  await assertFails(bobCol.get());
  await assertFails(bobCol.doc("bob_notice_1").get());
  await assertFails(
    bobCol.doc("bob_notice_1").update({ status: "SELESAI", updatedAt: new Date(Date.now() - 500) })
  );
  await assertFails(bobCol.doc("bob_notice_1").delete());

  // Identity spoofing
  await assertFails(
    aliceCol.doc("spoof_1").set(validNoticePayload(BOB_UID))
  );

  // Redundant @DocumentId 'id' field rejected
  await assertFails(
    aliceCol.doc("with_id").set({
      ...validNoticePayload(ALICE_UID),
      id: "with_id",
    })
  );

  // Ghost field rejected (Shadow Update Test)
  await assertFails(
    aliceCol.doc("ghost_1").set({
      ...validNoticePayload(ALICE_UID),
      isAdmin: true,
    })
  );

  // Invalid category / priority / status / empty title / oversized title
  await assertFails(
    aliceCol.doc("bad_cat").set(validNoticePayload(ALICE_UID, { category: "RANDOM" }))
  );
  await assertFails(
    aliceCol.doc("bad_prio").set(validNoticePayload(ALICE_UID, { priority: "CRITICAL" }))
  );
  await assertFails(
    aliceCol.doc("bad_status").set(validNoticePayload(ALICE_UID, { status: "CLOSED" }))
  );
  await assertFails(
    aliceCol.doc("empty_title").set(validNoticePayload(ALICE_UID, { title: "" }))
  );
  await assertFails(
    aliceCol.doc("long_title").set(validNoticePayload(ALICE_UID, { title: "x".repeat(121) }))
  );

  // Tampered future timestamp rejected
  await assertFails(
    aliceCol.doc("future_ts").set(
      validNoticePayload(ALICE_UID, {
        createdAt: new Date(Date.now() + 60000),
        updatedAt: new Date(Date.now() + 60000),
      })
    )
  );

  // Immutable createdAt mutation rejected on update
  await assertSucceeds(aliceCol.doc("imm_1").set(validNoticePayload(ALICE_UID)));
  await assertFails(
    aliceCol.doc("imm_1").update({
      createdAt: new Date(Date.now() - 500),
      updatedAt: new Date(Date.now() - 500),
    })
  );

  // Ghost field on update rejected
  await assertFails(
    aliceCol.doc("imm_1").update({
      status: "DIPROSES",
      isVerified: true,
      updatedAt: new Date(Date.now() - 500),
    })
  );
});

test("Activity logs subcollection: append-only owner access and strict bounds", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const aliceLogs = aliceDb
    .collection("users")
    .doc(ALICE_UID)
    .collection("notices")
    .doc("notice_1")
    .collection("activities");

  await assertSucceeds(aliceLogs.get());
  await assertSucceeds(
    aliceLogs.doc("act_1").set(validActivityPayload(ALICE_UID, "notice_1"))
  );

  // Append-only: update must fail even for owner
  await assertFails(
    aliceLogs.doc("act_1").update({ summary: "Diubah diam-diam" })
  );

  // Mismatched noticeId must fail
  await assertFails(
    aliceLogs.doc("act_2").set(validActivityPayload(ALICE_UID, "other_notice"))
  );

  // Cross-user read & write must fail
  const bobLogs = bobDb
    .collection("users")
    .doc(ALICE_UID)
    .collection("notices")
    .doc("notice_1")
    .collection("activities");
  await assertFails(bobLogs.get());
  await assertFails(
    bobLogs.doc("act_bob").set(validActivityPayload(BOB_UID, "notice_1"))
  );

  // Owner can delete during cleanup
  await assertSucceeds(aliceLogs.doc("act_1").delete());
});
