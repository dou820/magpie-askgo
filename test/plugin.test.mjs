import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { afterEach, beforeEach, test } from "node:test"

import { AskGoPlugin, _internal as I } from "../index.mjs"

const realFetch = globalThis.fetch
let dir

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "askgo-test-"))
})

afterEach(() => {
  globalThis.fetch = realFetch
  try {
    fs.rmSync(dir, { recursive: true, force: true })
  } catch {}
})

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  })
}

function sseResponse(events) {
  const text = events.map((e) => `data: ${typeof e === "string" ? e : JSON.stringify(e)}\n\n`).join("")
  return new Response(
    new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode(text))
        c.close()
      },
    }),
    { status: 200, headers: { "content-type": "text/event-stream" } },
  )
}

async function sseToObjects(res) {
  const text = await res.text()
  const out = []
  for (const block of text.split("\n\n")) {
    const line = block.trim()
    if (!line.startsWith("data:")) continue
    const payload = line.slice(5).trim()
    if (payload === "[DONE]") {
      out.push("[DONE]")
      continue
    }
    try {
      out.push(JSON.parse(payload))
    } catch {}
  }
  return out
}

const AUTH = {
  type: "api",
  key: "token-abc",
  accountId: "a@b.c",
  metadata: { openId: "open-1", murmur: "murmur-1", userId: 42, email: "a@b.c" },
}

// ---------------------------------------------------------------------------

test("rsaEncrypt produces a 2048-bit base64 ciphertext", () => {
  const a = I.rsaEncrypt("hello")
  const b = I.rsaEncrypt("hello")
  assert.equal(a.length, 344)
  assert.match(a, /^[A-Za-z0-9+/]+=*$/)
  assert.notEqual(a, b) // PKCS#1 v1.5 padding is randomized
})

test("parseModelType accepts numeric ids and prefixed ones", () => {
  assert.equal(I.parseModelType("57"), 57)
  assert.equal(I.parseModelType("askgo/88"), 88)
  assert.equal(I.parseModelType("askgo-101"), 101)
  assert.ok(Number.isNaN(I.parseModelType("abc")))
})

test("reasoningLevel maps OpenAI effort to AskGo levels", () => {
  assert.equal(I.reasoningLevel("low"), 1)
  assert.equal(I.reasoningLevel("medium"), 2)
  assert.equal(I.reasoningLevel("high"), 3)
  assert.equal(I.reasoningLevel(undefined), 0)
})

test("flattenConversation keeps a single user message as-is", () => {
  assert.equal(I.flattenConversation([{ role: "user", content: "你好" }]), "你好")
  const flat = I.flattenConversation([
    { role: "system", content: "你是助手" },
    { role: "user", content: "第一问" },
    { role: "assistant", content: "第一答" },
    { role: "user", content: [{ type: "text", text: "第二问" }] },
  ])
  assert.match(flat, /【系统设定】\n你是助手/)
  assert.match(flat, /【助手】\n第一答/)
  assert.match(flat, /【用户】\n第二问/)
})

test("parseUsage reads AskGo usage JSON strings", () => {
  const u = I.parseUsage(JSON.stringify({ input_tokens: 10, output_tokens: 20, credit: 1 }))
  assert.deepEqual(u, { prompt_tokens: 10, completion_tokens: 20, total_tokens: 30 })
  assert.equal(I.parseUsage("not json"), null)
})

test("flattenChatModels keeps only text chat models and marks thinking", () => {
  const groups = [
    {
      type: "chat",
      title: "对话",
      Models: [
        { BaseModel: { name: "GPT-5", model_type: 57, model_level: 1 }, credit: 1 },
        {
          BaseModel: { name: "深度思考", model_type: 88, model_level: 2 },
          thinking_options: [{ level: 1 }, { level: 2 }],
          credit: 2,
        },
        { BaseModel: { name: "画图", model_type: 5, model_level: 3 } },
      ],
    },
    { type: "draw", Models: [{ BaseModel: { name: "Draw", model_type: 99, model_level: 3 } }] },
    { type: "chat", Models: [{ BaseModel: { name: "GPT-5 重复", model_type: 57, model_level: 1 } }] },
  ]
  const models = I.flattenChatModels(groups)
  assert.deepEqual(
    models.map((m) => [m.modelType, m.name, m.thinking]),
    [
      [57, "GPT-5", false],
      [88, "深度思考", true],
    ],
  )
})

test("password login stores token + metadata after profile lookup", async () => {
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url)
    const body = init.body ? JSON.parse(init.body) : null
    calls.push({ url: u, method: init.method, body, headers: init.headers })
    if (u.includes("/app/account/login/askgo_login_v2")) {
      assert.equal(body.login_type, 3)
      assert.equal(body.email, "a@b.c")
      assert.equal(body.password, "secret")
      assert.equal(body.app_id, "onlyask")
      return jsonResponse({ code: 0, data: { token: "tok-1", open_id: "op-1" } })
    }
    if (u.includes("/app/user/get")) {
      assert.equal(init.headers.authorization, "tok-1")
      assert.equal(body.open, body.open_id ? body.open : null)
      assert.equal(body.open_id.length, 344)
      return jsonResponse({
        code: 0,
        data: { id: 42, ua: "server-murmur", email: "a@b.c", member_name: "Pro" },
      })
    }
    throw new Error("unexpected " + u)
  }
  const hooks = await AskGoPlugin({ directory: dir })
  const method = hooks.auth.methods.find((m) => m.label === "AskGo 账号密码登录")
  const out = await method.authorize({ account: "a@b.c", password: "secret" })
  assert.equal(out.type, "success")
  assert.equal(out.key, "tok-1")
  assert.equal(out.accountId, "a@b.c")
  assert.equal(out.metadata.openId, "op-1")
  assert.equal(out.metadata.userId, 42)
  assert.equal(out.metadata.murmur, "server-murmur")
  assert.equal(out.metadata.plan, "Pro")
  assert.equal(calls.length, 2)
})

test("password login surfaces AskGo business errors", async () => {
  globalThis.fetch = async () =>
    jsonResponse({ code: 10001, msg: "账号或密码错误" })
  const hooks = await AskGoPlugin({ directory: dir })
  const method = hooks.auth.methods.find((m) => m.label === "AskGo 账号密码登录")
  const out = await method.authorize({ account: "a@b.c", password: "wrong" })
  assert.equal(out.type, "failed")
  assert.equal(out.error, "账号或密码错误")
})

test("token login rejects a token AskGo says is expired", async () => {
  globalThis.fetch = async () => jsonResponse({ code: 10004, msg: "登录已过期" })
  const hooks = await AskGoPlugin({ directory: dir })
  const method = hooks.auth.methods.find((m) => m.label === "粘贴 AskGo 登录 Token")
  const out = await method.authorize({ token: "old-token" })
  assert.equal(out.type, "failed")
  assert.match(out.error, /token 无效|过期/)
})

test("email code login is one flow: email -> send code -> code -> log in", async () => {
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url)
    const body = init.body ? JSON.parse(init.body) : null
    calls.push({ url: u, body })
    if (u.includes("/app/captcha/get/email_code")) {
      return jsonResponse({ code: 0, data: null })
    }
    if (u.includes("/app/account/login/askgo_login_v2")) {
      assert.equal(body.login_type, 2)
      assert.equal(body.email, "a@b.c")
      assert.equal(body.email_code, "123456")
      assert.equal(body.app_id, "onlyask")
      return jsonResponse({ code: 0, data: { token: "tok-mail", open_id: "op-mail" } })
    }
    if (u.includes("/app/user/get")) {
      return jsonResponse({ code: 0, data: { id: 7, ua: "mail-murmur", email: "a@b.c" } })
    }
    throw new Error("unexpected " + u)
  }
  const hooks = await AskGoPlugin({ directory: dir })
  const method = hooks.auth.methods.find((m) => m.label === "AskGo 邮箱验证码登录")
  assert.equal(typeof method.ask, "function")

  // step 1: ask for the email
  const q1 = await method.ask({})
  assert.equal(q1.key, "email")
  assert.equal(q1.type, "text")
  assert.equal(calls.length, 0)

  // bad email is refused before anything is sent
  await assert.rejects(() => method.ask({ email: "not-an-email" }), /邮箱格式不正确/)
  assert.equal(calls.length, 0)

  // step 2: answering email sends the code and asks for it
  const q2 = await method.ask({ email: "a@b.c" })
  assert.equal(q2.key, "email_code")
  assert.equal(q2.type, "password")
  assert.match(q2.message, /验证码已发送到 a@b\.c/)
  assert.equal(calls.length, 1)
  assert.match(calls[0].url, /\/app\/captcha\/get\/email_code$/)
  assert.equal(calls[0].body.email, "a@b.c")
  assert.equal(calls[0].body.scene_type, 1)

  // re-asking inside the cooldown does not send a second mail
  const q2b = await method.ask({ email: "a@b.c" })
  assert.equal(q2b.key, "email_code")
  assert.equal(calls.length, 1)

  // step 3: with the code answered there is nothing left to ask
  assert.equal(await method.ask({ email: "a@b.c", email_code: "123456" }), null)

  // step 4: authorize logs in directly with the email + code
  const out = await method.authorize({ email: "a@b.c", email_code: "123456" })
  assert.equal(out.type, "success")
  assert.equal(out.key, "tok-mail")
  assert.equal(out.metadata.openId, "op-mail")
  assert.equal(out.accountId, "a@b.c")
})

test("sms code login is one flow: phone -> send code -> code -> log in", async () => {
  const calls = []
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url)
    const body = init.body ? JSON.parse(init.body) : null
    calls.push({ url: u, body })
    if (u.includes("/app/captcha/get/sms_code")) return jsonResponse({ code: 0, data: null })
    if (u.includes("/app/account/login/sms_code")) {
      assert.equal(body.account_name, "13800138000")
      assert.equal(body.sms_code, "654321")
      assert.equal(body.kingdom, "+86")
      return jsonResponse({ code: 0, data: { token: "tok-sms", open_id: "op-sms" } })
    }
    if (u.includes("/app/user/get")) {
      return jsonResponse({ code: 0, data: { id: 8, ua: "sms-murmur" } })
    }
    throw new Error("unexpected " + u)
  }
  const hooks = await AskGoPlugin({ directory: dir })
  const method = hooks.auth.methods.find((m) => m.label === "AskGo 短信验证码登录")
  assert.equal((await method.ask({})).key, "phone")
  await assert.rejects(() => method.ask({ phone: "123" }), /手机号格式不正确/)
  const q2 = await method.ask({ phone: "13800138000" })
  assert.equal(q2.key, "sms_code")
  assert.match(q2.message, /验证码已发送到 \+86 13800138000/)
  assert.match(calls[0].url, /\/app\/captcha\/get\/sms_code$/)
  assert.equal(calls[0].body.call_number, "13800138000")
  assert.equal(await method.ask({ phone: "13800138000", sms_code: "654321" }), null)
  const out = await method.authorize({ phone: "13800138000", sms_code: "654321" })
  assert.equal(out.type, "success")
  assert.equal(out.key, "tok-sms")
  assert.equal(out.accountId, "13800138000")
})

test("email/sms login methods satisfy magpie's keyAsked check (a password prompt + authorize)", async () => {
  const hooks = await AskGoPlugin({ directory: dir })
  for (const label of ["AskGo 邮箱验证码登录", "AskGo 短信验证码登录"]) {
    const m = hooks.auth.methods.find((x) => x.label === label)
    assert.equal(Array.isArray(m.prompts) && m.prompts.some((p) => p.type === "password"), true)
    assert.equal(typeof m.authorize, "function")
    assert.equal(typeof m.ask, "function")
  }
})

test("models hook turns AskGo model_set_list into provider models", async () => {
  globalThis.fetch = async (url, init = {}) => {
    assert.match(String(url), /\/app\/chat\/model_list_v2$/)
    const body = JSON.parse(init.body)
    assert.equal(body.open_id, "murmur-1")
    assert.equal(body.sceneid, 10)
    assert.equal(init.headers.authorization, "token-abc")
    return jsonResponse({
      code: 0,
      data: {
        model_set_list: [
          {
            type: "chat",
            Models: [
              { BaseModel: { name: "GPT-5", model_type: 57, model_level: 1 }, credit: 1 },
              {
                BaseModel: { name: "深度思考", model_type: 88, model_level: 2 },
                thinking_options: [{ level: 1 }],
              },
            ],
          },
        ],
      },
    })
  }
  const hooks = await AskGoPlugin({ directory: dir })
  const template = {
    57: {
      name: "x",
      id: "askgo-chat",
      api: { id: "askgo-chat", npm: "@ai-sdk/openai-compatible", url: "https://askgo.co/v1" },
      capabilities: {},
    },
  }
  const given = { "askgo-chat": { ...template[57], id: "askgo-chat" } }
  const out = await hooks.provider.models({ models: given }, { auth: AUTH })
  assert.deepEqual(Object.keys(out).sort(), ["57", "88"])
  assert.equal(out["57"].name, "GPT-5")
  assert.equal(out["57"].id, "57")
  // the API id sent to the plugin's fetch must be the numeric mode_type, never the template id
  assert.equal(out["57"].api.id, "57")
  assert.equal(out["88"].api.id, "88")
  assert.equal(out["57"].api.url, "https://askgo.co/v1")
  assert.equal(out["57"].capabilities.toolcall, false)
  assert.equal(out["57"].capabilities.reasoning, false)
  assert.equal(out["57"].tag, "消耗 1 积分")
  assert.equal(out["88"].capabilities.reasoning, true)
  assert.deepEqual(Object.keys(out["88"].variants), ["low", "medium", "high"])
})

test("models hook flags an expired login for sign-in again", async () => {
  globalThis.fetch = async () => jsonResponse({ code: 10004, msg: "登录已过期" })
  const hooks = await AskGoPlugin({ directory: dir })
  await assert.rejects(
    () => hooks.provider.models({ models: { "askgo-chat": { id: "askgo-chat" } } }, { auth: AUTH }),
    (e) => e.signIn === "expired",
  )
})

function makeChatStub(record) {
  let sessionSeq = 700
  const sse = [
    { event: "think", message: "先想一下。" },
    { event: "answer", message: "你" },
    { event: "answer", message: "好！" },
    { event: "usage", message: JSON.stringify({ input_tokens: 5, output_tokens: 3, credit: 1 }) },
    "[DONE]",
  ]
  return async (url, init = {}) => {
    const u = String(url)
    const body = init.body ? JSON.parse(init.body) : null
    if (u.includes("/app/session/create")) {
      record.creates.push(body)
      sessionSeq += 1
      return jsonResponse({ code: 0, data: { session_id: sessionSeq } })
    }
    if (u.includes("/app/user/get_server_time")) {
      return jsonResponse({ code: 0, data: { time: 1700000000000 } })
    }
    if (u.includes("/app/chat/model_responses")) {
      record.chats.push({ body, headers: init.headers })
      return sseResponse(sse)
    }
    throw new Error("unexpected " + u)
  }
}

test("streaming chat: SSE mapping, session reuse, branch fallback, non-stream", async () => {
  const record = { creates: [], chats: [] }
  globalThis.fetch = makeChatStub(record)
  const hooks = await AskGoPlugin({ directory: dir })
  const loader = await hooks.auth.loader(async () => AUTH)

  // --- turn 1 (stream) ---
  const res1 = await loader.fetch("https://askgo.co/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({
      model: "57",
      stream: true,
      messages: [{ role: "user", content: "你好" }],
    }),
  })
  assert.equal(res1.status, 200)
  assert.match(res1.headers.get("content-type"), /text\/event-stream/)
  const chunks = await sseToObjects(res1)
  assert.equal(chunks[chunks.length - 1], "[DONE]")
  const meta = chunks.slice(0, -1)
  assert.equal(meta[0].choices[0].delta.role, "assistant")
  const text = meta.map((c) => c.choices?.[0]?.delta?.content || "").join("")
  assert.equal(text, "你好！")
  const reasoning = meta.map((c) => c.choices?.[0]?.delta?.reasoning_content || "").join("")
  assert.equal(reasoning, "先想一下。")
  const last = meta[meta.length - 1]
  assert.equal(last.choices[0].finish_reason, "stop")
  assert.deepEqual(last.usage, { prompt_tokens: 5, completion_tokens: 3, total_tokens: 8 })
  assert.equal(meta.every((c) => c.object === "chat.completion.chunk" && c.model === "57"), true)

  assert.equal(record.creates.length, 1)
  assert.equal(record.creates[0].mode_type, 57)
  assert.equal(record.creates[0].title, "你好")
  const chat1 = record.chats[0].body
  assert.equal(chat1.session_id, 701)
  assert.equal(chat1.mode_type, 57)
  assert.equal(chat1.question, "你好")
  assert.equal(chat1.open_id, "open-1")
  assert.equal(chat1.ua, "murmur-1")
  assert.equal(chat1.app_id, "onlyask")
  assert.equal(chat1.isregenerate, "false")
  assert.equal(chat1.land, "zh-CN")
  assert.equal(record.chats[0].headers.authorization, "token-abc")
  assert.equal(typeof chat1.sign, "string")
  assert.equal(chat1.sign.length, 344)

  // --- turn 2 (stream): same session, only the new question is sent ---
  const res2 = await loader.fetch("https://askgo.co/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({
      model: "57",
      stream: true,
      messages: [
        { role: "user", content: "你好" },
        { role: "assistant", content: "你好！" },
        { role: "user", content: "继续" },
      ],
    }),
  })
  await res2.text()
  assert.equal(record.creates.length, 1)
  assert.equal(record.chats[1].body.session_id, 701)
  assert.equal(record.chats[1].body.question, "继续")

  // --- edited / branched history: new session, flattened context ---
  const res3 = await loader.fetch("https://askgo.co/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({
      model: "57",
      stream: true,
      messages: [
        { role: "user", content: "你好" },
        { role: "assistant", content: "被改写的回答" },
        { role: "user", content: "再来" },
      ],
    }),
  })
  await res3.text()
  assert.equal(record.creates.length, 2)
  const chat3 = record.chats[2].body
  assert.equal(chat3.session_id, 702)
  assert.match(chat3.question, /【用户】\n你好/)
  assert.match(chat3.question, /【助手】\n被改写的回答/)
  assert.match(chat3.question, /【用户】\n再来/)

  // --- non-stream request returns a chat.completion JSON ---
  const res4 = await loader.fetch("https://askgo.co/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({
      model: "88",
      stream: false,
      reasoning_effort: "high",
      messages: [{ role: "system", content: "你是翻译" }, { role: "user", content: "hello" }],
    }),
  })
  const obj = await res4.json()
  assert.equal(obj.object, "chat.completion")
  assert.equal(obj.choices[0].message.content, "你好！")
  assert.equal(obj.choices[0].message.reasoning_content, "先想一下。")
  assert.equal(obj.usage.total_tokens, 8)
  const chat4 = record.chats[3].body
  assert.equal(chat4.mode_type, 88)
  assert.equal(chat4.thinking_effort, 3)
  assert.match(chat4.question, /【系统设定】\n你是翻译/)
})

test("expired login during chat returns 401 with the sign-in header", async () => {
  globalThis.fetch = async (url) => {
    if (String(url).includes("/app/session/create")) {
      return jsonResponse({ code: 0, data: { session_id: 800 } })
    }
    return jsonResponse({ code: 0, data: { time: 1700000000000 } })
  }
  const hooks = await AskGoPlugin({ directory: dir })
  const loader = await hooks.auth.loader(async () => AUTH)
  // model_responses returns an application/json business error despite HTTP 200
  let step = 0
  globalThis.fetch = async (url) => {
    const u = String(url)
    if (u.includes("/app/session/create")) return jsonResponse({ code: 0, data: { session_id: 800 } })
    if (u.includes("/app/user/get_server_time")) return jsonResponse({ code: 0, data: { time: 1700000000000 } })
    step++
    return jsonResponse({ code: 10004, msg: "登录已过期" })
  }
  const res = await loader.fetch("https://askgo.co/v1/chat/completions", {
    method: "POST",
    body: JSON.stringify({ model: "57", stream: true, messages: [{ role: "user", content: "hi" }] }),
  })
  assert.equal(step, 1)
  assert.equal(res.status, 401)
  assert.equal(res.headers.get("x-magpie-sign-in"), "expired")
  const body = await res.json()
  assert.match(body.error.message, /登录已过期/)
})

test("rate-limit business errors map to 429", () => {
  const res = I.askGoErrorToResponse(new I.ApiError(10002, "操作过于频繁，请稍后再试", 200))
  assert.equal(res.status, 429)
  const res2 = I.askGoErrorToResponse(new I.ApiError(10003, "积分不足", 200))
  assert.equal(res2.status, 403)
})

test("usage hook reports total points and breakdown windows", async () => {
  let bodySeen = null
  globalThis.fetch = async (url, init = {}) => {
    assert.match(String(url), /\/app\/user\/integral$/)
    bodySeen = JSON.parse(init.body)
    assert.equal(init.headers.authorization, "token-abc")
    return jsonResponse({
      code: 0,
      data: { points_day: 10, points_month: 20, points_vip: 30, points_free: 40 },
    })
  }
  const hooks = await AskGoPlugin({ directory: dir })
  const out = await hooks.auth.usage(async () => AUTH)
  assert.equal(bodySeen.open_id, "murmur-1")
  assert.equal(out.user, "a@b.c")
  assert.equal(out.windows[0].name, "积分")
  assert.equal(out.windows[0].balance, 100)
  assert.equal(out.windows[0].balanceText, "100")
  assert.equal(out.windows.length, 5)
})

test("usage hook flags an expired login", async () => {
  globalThis.fetch = async () => jsonResponse({ code: 10004, msg: "登录已过期" })
  const hooks = await AskGoPlugin({ directory: dir })
  const out = await hooks.auth.usage(async () => AUTH)
  assert.equal(out.signIn, "expired")
  assert.match(out.error, /登录已过期/)
})

test("checkin hook reports today's daily points as claimed", async () => {
  let seen = null
  globalThis.fetch = async (url, init = {}) => {
    assert.match(String(url), /\/app\/user\/integral$/)
    seen = { body: JSON.parse(init.body), headers: init.headers }
    return jsonResponse({
      code: 0,
      data: { points_day: 50, points_month: 0, points_vip: 0, points_free: 260 },
    })
  }
  const hooks = await AskGoPlugin({ directory: dir })
  assert.equal(typeof hooks.auth.checkin, "function")
  const out = await hooks.auth.checkin(async () => AUTH)
  assert.equal(seen.body.open_id, "murmur-1")
  assert.equal(seen.body.land, "zh-CN")
  assert.equal(seen.headers.authorization, "token-abc")
  assert.equal(out.outcome, "claimed")
  assert.equal(out.credit, 50)
  assert.match(out.message, /50/)
  assert.match(out.message, /310/)
})

test("checkin hook is done when today's daily points are already used", async () => {
  globalThis.fetch = async () =>
    jsonResponse({
      code: 0,
      data: { points_day: 0, points_month: 0, points_vip: 0, points_free: 130 },
    })
  const hooks = await AskGoPlugin({ directory: dir })
  const out = await hooks.auth.checkin(async () => AUTH)
  assert.equal(out.outcome, "done")
  assert.equal(out.credit, undefined)
  assert.match(out.message, /130/)
})

test("checkin hook flags an expired login so magpie can prompt to sign in again", async () => {
  globalThis.fetch = async () => jsonResponse({ code: 10004, msg: "登录已过期" })
  const hooks = await AskGoPlugin({ directory: dir })
  const out = await hooks.auth.checkin(async () => AUTH)
  assert.equal(out.outcome, "failed")
  assert.equal(out.signIn, "expired")
  assert.match(out.message, /登录已过期/)
})

test("checkin hook fails cleanly without login or on network errors", async () => {
  const hooks = await AskGoPlugin({ directory: dir })
  const noAuth = await hooks.auth.checkin(async () => null)
  assert.equal(noAuth.outcome, "failed")
  globalThis.fetch = async () => {
    throw new Error("network down")
  }
  const netErr = await hooks.auth.checkin(async () => AUTH)
  assert.equal(netErr.outcome, "failed")
  assert.match(netErr.message, /network down/)
})