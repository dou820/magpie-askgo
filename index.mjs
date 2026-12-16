// magpie-askgo — AskGo (https://askgo.co) provider plugin for magpie / OpenCode.
//
// It signs in with an AskGo account (password, email/SMS code, or a token
// copied from the browser), lists that account's chat models, and turns the
// website's own /app/chat/model_responses SSE stream into OpenAI Chat
// Completions responses that magpie's gateway can hand to any agent.

import crypto from "node:crypto"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

const PROVIDER = "askgo"
const ORIGIN = "https://askgo.co"
const APP_ID = "onlyask"
const LAND = "zh-CN"
const DEVICE_TYPE = "pc"
const MODEL_TEMPLATE_ID = "askgo-chat"
const DEFAULT_CONTEXT = 128000
const DEFAULT_OUTPUT = 16384
const SESSION_MAX_ENTRIES = 500

// Public key the AskGo web client uses for the request `sign` field and the
// encrypted guest fingerprint (RSA PKCS#1 v1.5, base64).
// The web client labels this SPKI key "RSA PUBLIC KEY"; OpenSSL wants the
// matching "PUBLIC KEY" armor, so it is written that way here.
const PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA3gguepATuKuGFOWxtVwO
XRiTHcge8IwtGwxf7larRK8PI4TT0lO6Xeda8b+7W03tonUU/SgtGX+RiGepbCHM
bjAPIVwA6s4RoOxg9GKv4l8/yQi1Rw4vxMERu1F0IQsT/LVM0M4Y7jRXofpR8TBr
FohmTe3tSN6/EtMXc2RyOuU3SAlvUt7ellhqSNXUytrYeXXFPmtQCqKHbDmYRro/
0SpoVhXU12UyReV2sUn/wjdt03+6NdEiLdtzstIfqppAYs/Duyb0q1i8oaPPrfru
W1nT1c2CoIgspa/C4dA+PMA5tT/uAGZtmvbY27ShzkWQzXH/zkwXj/Q/jANdT4n4
fQIDAQAB
-----END PUBLIC KEY-----`

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

class ApiError extends Error {
  constructor(code, msg, status) {
    super(msg || `AskGo 返回错误 ${code}`)
    this.name = "ApiError"
    this.code = Number(code) || 0
    this.status = status || 0
  }
}

function isAuthCode(code) {
  return Number(code) === 10004 || Number(code) === 10005
}

function rsaEncrypt(text) {
  return crypto
    .publicEncrypt(
      { key: PUBLIC_KEY, padding: crypto.constants.RSA_PKCS1_PADDING },
      Buffer.from(String(text), "utf8"),
    )
    .toString("base64")
}

function newMurmur() {
  // A stable per-login device fingerprint string (hex, 32 chars like the web client's).
  return crypto.randomBytes(16).toString("hex")
}

function sha256(text) {
  return crypto.createHash("sha256").update(String(text)).digest("hex")
}

function uuid() {
  return crypto.randomUUID()
}

function promptText(prompt) {
  if (prompt == null) return ""
  if (typeof prompt === "string") return prompt
  if (Array.isArray(prompt)) return prompt.map(promptText).join("")
  if (typeof prompt === "object") {
    if (typeof prompt.text === "string") return prompt.text
    if (typeof prompt.content === "string") return prompt.content
    if (Array.isArray(prompt.content)) return promptText(prompt.content)
  }
  return ""
}

function booleanOr(value, fallback) {
  return typeof value === "boolean" ? value : fallback
}

// ---------------------------------------------------------------------------
// AskGo HTTP API
// ---------------------------------------------------------------------------

function apiHeaders(token) {
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    "x-request-uuid": uuid(),
    origin: ORIGIN,
    referer: ORIGIN + "/",
  }
  if (token) headers.authorization = token
  return headers
}

async function api(pathname, body, { token, method = "POST", signal, raw = false } = {}) {
  const url = ORIGIN + pathname + (method === "GET" ? "?app_id=" + APP_ID : "")
  const init = { method, headers: apiHeaders(token), signal }
  if (method !== "GET") {
    init.body = JSON.stringify({ app_id: APP_ID, ...(body || {}) })
  }
  let res
  try {
    res = await fetch(url, init)
  } catch (e) {
    if (e?.name === "AbortError") throw e
    throw new ApiError(0, `无法连接 AskGo：${e?.message || e}`, 0)
  }
  const text = await res.text()
  let json
  try {
    json = JSON.parse(text)
  } catch {
    throw new ApiError(0, `AskGo 返回了非 JSON 内容（HTTP ${res.status}）`, res.status)
  }
  if (!json || typeof json !== "object") {
    throw new ApiError(0, `AskGo 返回内容无法识别（HTTP ${res.status}）`, res.status)
  }
  if (Number(json.code) !== 0) {
    throw new ApiError(json.code, json.msg || json.message || `AskGo 错误 ${json.code}`, res.status)
  }
  return raw ? json : json
}

async function fetchProfile(token, murmur) {
  const r = await api(
    "/app/user/get",
    {
      open: murmur,
      open_id: rsaEncrypt(murmur),
      equipment: DEVICE_TYPE,
      land: LAND,
    },
    { token },
  )
  return r.data || {}
}

// Points summary. AskGo has no manual check-in endpoint: its daily 50 points
// are refreshed by the service each day ("每日获得 50 积分"). Reading this
// endpoint once a day is the closest thing to a check-in and doubles as the
// trigger/confirmation that the daily grant is available.
async function fetchIntegral(token, murmur) {
  const r = await api("/app/user/integral", { open_id: murmur, land: LAND }, { token })
  const d = r?.data || {}
  const day = Number(d.points_day) || 0
  const month = Number(d.points_month) || 0
  const vip = Number(d.points_vip) || 0
  const free = Number(d.points_free) || 0
  return { day, month, vip, free, total: day + month + vip + free, raw: d }
}

// The request signature: RSA(JSON.stringify({ id, time, str: "qsmw" })).
async function makeSign(token, userId) {
  let serverTime = Date.now()
  try {
    const r = await api("/app/user/get_server_time", null, { token, method: "GET" })
    if (r?.data?.time) serverTime = r.data.time
  } catch (e) {
    if (e instanceof ApiError && isAuthCode(e.code)) throw e
    // A failed clock lookup falls back to local time, like the web client does.
  }
  return rsaEncrypt(JSON.stringify({ id: userId, time: serverTime, str: "qsmw" }))
}

async function fetchModelGroups(token, murmur) {
  const r = await api(
    "/app/chat/model_list_v2",
    { open_id: murmur, domain: ORIGIN, sceneid: 10, land: LAND },
    { token },
  )
  const list = r?.data?.model_set_list
  return Array.isArray(list) ? list : []
}

function flattenChatModels(groups) {
  const out = []
  for (const group of groups) {
    if (!group || typeof group !== "object") continue
    const type = String(group.type || "").toLowerCase()
    // Only plain chat model groups. draw / video / Music are different APIs.
    if (type && type !== "chat") continue
    const models = Array.isArray(group.Models) ? group.Models : []
    for (const item of models) {
      if (!item || typeof item !== "object") continue
      const base = item.BaseModel || {}
      const modelType = Number(base.model_type ?? item.model_type)
      if (!Number.isFinite(modelType) || modelType <= 0) continue
      const level = Number(base.model_level ?? base.level ?? item.model_level ?? 1)
      // level 1/2 = chat (basic / advanced). 3 image, 4 video, 5 music.
      if (level !== 1 && level !== 2) continue
      const thinking = Array.isArray(item.thinking_options) ? item.thinking_options.length > 0 : false
      out.push({
        modelType,
        name: String(base.name || item.name || `AskGo ${modelType}`),
        description: String(base.description || item.description || ""),
        level,
        credit: Number(item.credit ?? 0),
        thinking,
        raw: item,
      })
    }
  }
  // The same mode_type should not be listed twice.
  const seen = new Set()
  return out.filter((m) => (seen.has(m.modelType) ? false : (seen.add(m.modelType), true)))
}

function findChatModel(groups, modelType) {
  return flattenChatModels(groups).find((m) => m.modelType === Number(modelType)) || null
}

// ---------------------------------------------------------------------------
// Session mapping: OpenAI requests are stateless, AskGo conversations are
// stateful. We anchor each conversation on (model + system text + first user
// message) and remember the AskGo session id plus the message-prefix hash we
// expect on the next turn.
// ---------------------------------------------------------------------------

function storeFile(directory) {
  const dir = directory || path.join(os.tmpdir(), "magpie-askgo")
  try {
    fs.mkdirSync(dir, { recursive: true })
  } catch {}
  return path.join(dir, "askgo-sessions.json")
}

function readStore(file) {
  try {
    const raw = fs.readFileSync(file, "utf8")
    const parsed = JSON.parse(raw)
    return parsed && typeof parsed === "object" ? parsed : {}
  } catch {
    return {}
  }
}

function writeStore(file, store) {
  try {
    // Trim old entries so the file does not grow forever.
    const accounts = Object.keys(store)
    for (const acc of accounts) {
      const entries = Object.entries(store[acc] || {})
      if (entries.length > SESSION_MAX_ENTRIES) {
        entries.sort((a, b) => (b[1]?.updatedAt || 0) - (a[1]?.updatedAt || 0))
        store[acc] = Object.fromEntries(entries.slice(0, SESSION_MAX_ENTRIES))
      }
    }
    fs.writeFileSync(file, JSON.stringify(store), "utf8")
  } catch {}
}

function conversationAnchor(modelType, messages) {
  const firstSystem = messages.find((m) => m.role === "system" || m.role === "developer")
  const firstUser = messages.find((m) => m.role === "user")
  return sha256(
    JSON.stringify({
      modelType: Number(modelType),
      system: promptText(firstSystem?.content),
      firstUser: promptText(firstUser?.content),
    }),
  )
}

function flattenConversation(messages) {
  const label = {
    system: "系统设定",
    developer: "系统设定",
    user: "用户",
    assistant: "助手",
    tool: "工具结果",
  }
  const parts = []
  for (const m of messages) {
    const text = promptText(m?.content)
    if (!text) continue
    if (messages.length === 1 && m.role === "user") return text
    parts.push(`【${label[m.role] || m.role}】\n${text}`)
  }
  return parts.join("\n\n")
}

function truncateTitle(text) {
  const clean = String(text || "").replace(/\s+/g, " ").trim()
  return (clean || "新会话").slice(0, 50)
}

// ---------------------------------------------------------------------------
// AskGo SSE -> OpenAI chat chunks
// ---------------------------------------------------------------------------

function parseUsage(message) {
  let data = message
  if (typeof message === "string") {
    try {
      data = JSON.parse(message)
    } catch {
      return null
    }
  }
  if (!data || typeof data !== "object") return null
  const input = Number(data.input_tokens ?? data.prompt_tokens)
  const output = Number(data.output_tokens ?? data.completion_tokens)
  const usage = {}
  if (Number.isFinite(input) && input >= 0) usage.prompt_tokens = input
  if (Number.isFinite(output) && output >= 0) usage.completion_tokens = output
  if (usage.prompt_tokens != null || usage.completion_tokens != null) {
    usage.total_tokens = (usage.prompt_tokens || 0) + (usage.completion_tokens || 0)
  }
  return Object.keys(usage).length ? usage : null
}

// Reads an AskGo SSE response body. Calls handlers.onAnswer / onThink / onUsage
// / onError as events arrive. Resolves when the stream ends or [DONE] is seen.
async function readAskGoStream(res, handlers = {}) {
  if (!res.body) return
  const reader = res.body.getReader()
  const decoder = new TextDecoder("utf-8")
  let buffer = ""
  let finished = false

  const handleBlock = (block) => {
    if (finished) return
    const dataLines = block
      .split("\n")
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).replace(/^ /, ""))
    if (!dataLines.length) return
    const payload = dataLines.join("\n").trim()
    if (!payload) return
    if (payload === "[DONE]") {
      finished = true
      handlers.onDone?.()
      return
    }
    let ev
    try {
      ev = JSON.parse(payload)
    } catch {
      return
    }
    if (!ev || typeof ev !== "object") return
    const code = ev.code != null ? Number(ev.code) : 0
    if (ev.event === "error" || (code && code !== 0 && !ev.event)) {
      finished = true
      const err = new ApiError(code || 0, ev.msg || ev.message || "AskGo 生成失败", 200)
      handlers.onError?.(err)
      return
    }
    switch (ev.event) {
      case "answer":
        if (typeof ev.message === "string" && ev.message) handlers.onAnswer?.(ev.message)
        break
      case "think":
        if (typeof ev.message === "string" && ev.message) handlers.onThink?.(ev.message)
        break
      case "usage": {
        const usage = parseUsage(ev.message)
        if (usage) handlers.onUsage?.(usage)
        break
      }
      default:
        break
    }
  }

  try {
    while (!finished) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      buffer = buffer.replace(/\r\n/g, "\n")
      let idx
      while (!finished && (idx = buffer.indexOf("\n\n")) >= 0) {
        const block = buffer.slice(0, idx)
        buffer = buffer.slice(idx + 2)
        handleBlock(block)
      }
    }
    if (!finished && buffer.trim()) handleBlock(buffer.trim())
  } finally {
    try {
      await reader.cancel()
    } catch {}
  }
}

function openaiErrorResponse(status, message, type = "askgo_error", code, extraHeaders = {}) {
  return new Response(JSON.stringify({ error: { message, type, code } }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extraHeaders },
  })
}

function askGoErrorToResponse(err) {
  const status = err.status
  if (err instanceof ApiError) {
    if (isAuthCode(err.code)) {
      return openaiErrorResponse(401, err.message, "authentication_error", err.code, {
        "x-magpie-sign-in": "expired",
      })
    }
    const msg = err.message || ""
    if (/频繁|限流|too many|rate limit/i.test(msg)) {
      return openaiErrorResponse(429, msg, "rate_limit_error", err.code)
    }
    if (/积分|额度|余额|次数|会员|权限|升级|VIP/i.test(msg)) {
      return openaiErrorResponse(403, msg, "permission_error", err.code)
    }
    return openaiErrorResponse(400, msg, "invalid_request_error", err.code)
  }
  const msg = err?.message || String(err)
  if (err?.name === "AbortError") return openaiErrorResponse(499, "请求已取消", "cancelled")
  return openaiErrorResponse(502, `AskGo 请求失败：${msg}`, "upstream_error")
}

function contentToText(content) {
  if (typeof content === "string") return content
  if (Array.isArray(content)) return content.map((part) => promptText(part)).join("")
  return promptText(content)
}

function parseModelType(model) {
  if (model == null) return NaN
  const s = String(model)
  // ids are plain numeric mode types; tolerate a "askgo/57" or "askgo-57" form too.
  const m = s.match(/(\d+)\s*$/)
  return m ? Number(m[1]) : NaN
}

function reasoningLevel(effort) {
  switch (String(effort || "").toLowerCase()) {
    case "low":
    case "minimal":
      return 1
    case "medium":
    case "med":
      return 2
    case "high":
    case "max":
      return 3
    default:
      return 0
  }
}

// ---------------------------------------------------------------------------
// Plugin
// ---------------------------------------------------------------------------

export const AskGoPlugin = async (input = {}) => {
  const directory = input?.directory || ""
  const sessionsPath = storeFile(directory)
  // Verification codes already requested, so re-rendering / re-asking the
  // sign-in step doesn't hit the send endpoint twice inside the cooldown.
  const codeSentAt = new Map()

  // Per-account session maps keyed by the account's own open id / email.
  const accountKey = (auth) =>
    String(auth?.metadata?.openId || auth?.metadata?.email || auth?.accountId || "default")

  async function createSession(token, auth, modelType, title) {
    const meta = auth?.metadata || {}
    const murmur = meta.murmur || newMurmur()
    const r = await api(
      "/app/session/create",
      {
        title: truncateTitle(title),
        open_id: murmur,
        mode_type: Number(modelType),
        prompt_id: 0,
      },
      { token },
    )
    const id = r?.data?.session_id ?? r?.data?.id
    if (!id) throw new ApiError(0, "AskGo 没有返回会话 id", 200)
    return id
  }

  async function chatFetch(reqBody, auth, signal) {
    const token = auth?.key
    const meta = auth?.metadata || {}
    const murmur = meta.murmur || newMurmur()
    const openId = meta.openId || murmur
    const modelType = parseModelType(reqBody.model)
    if (!Number.isFinite(modelType) || modelType <= 0) {
      throw new ApiError(0, `未知的 AskGo 模型：${reqBody.model}`, 400)
    }
    const messages = Array.isArray(reqBody.messages) ? reqBody.messages : []
    if (!messages.length) throw new ApiError(0, "messages 为空", 400)
    const lastUserIndex = (() => {
      for (let i = messages.length - 1; i >= 0; i--) if (messages[i]?.role === "user") return i
      return messages.length - 1
    })()
    const lastMsg = messages[lastUserIndex]
    const userText = contentToText(lastMsg?.content).trim()
    if (!userText) throw new ApiError(0, "最后一条用户消息为空", 400)

    const prefix = messages.slice(0, lastUserIndex)
    const prefixHash = sha256(JSON.stringify(prefix))
    const anchor = conversationAnchor(modelType, messages)
    const store = readStore(sessionsPath)
    const accKey = accountKey(auth)
    store[accKey] ||= {}
    const keyHash = anchor
    let session = store[accKey][keyHash]

    let question
    let sessionId
    let createdSession = false
    if (session && session.nextPrefixHash === prefixHash && session.sessionId) {
      // Same conversation, one more turn: AskGo already holds the history.
      sessionId = session.sessionId
      question = userText
    } else {
      // New conversation, edited/branched history, or a lost mapping: start a
      // fresh AskGo session and give it the whole conversation as context.
      const flattened = flattenConversation(messages).trim()
      question = flattened || userText
      sessionId = await createSession(token, auth, modelType, userText)
      createdSession = true
    }

    const userId = meta.userId ?? ""
    let sign
    try {
      sign = await makeSign(token, userId)
    } catch (e) {
      if (e instanceof ApiError && isAuthCode(e.code)) throw e
      throw e
    }

    const body = {
      app_id: APP_ID,
      open_id: openId,
      question,
      session_id: Number(sessionId),
      ua: murmur,
      isregenerate: "false",
      domain: ORIGIN,
      sign,
      quote: "",
      land: LAND,
      mode_type: modelType,
    }
    const effort = reasoningLevel(reqBody.reasoning_effort)
    if (effort) body.thinking_effort = effort

    const upstream = await fetch(ORIGIN + "/app/chat/model_responses", {
      method: "POST",
      headers: apiHeaders(token),
      body: JSON.stringify(body),
      signal,
    })

    const contentType = upstream.headers.get("content-type") || ""
    if (!upstream.ok || contentType.includes("application/json")) {
      let data = null
      try {
        data = await upstream.json()
      } catch {}
      if (data && Number(data.code) !== 0) {
        throw new ApiError(data.code, data.msg || data.message, upstream.status)
      }
      if (!upstream.ok) {
        throw new ApiError(0, `AskGo 返回 HTTP ${upstream.status}`, upstream.status)
      }
      // HTTP 200 with a JSON body that has no business error: treat as an error text.
      throw new ApiError(0, data?.msg || "AskGo 返回了 JSON 而不是流式回答", 502)
    }

    const saveSession = (fullText) => {
      try {
        const nextPrefix = [
          ...messages,
          { role: "assistant", content: fullText },
        ]
        store[accKey][keyHash] = {
          sessionId,
          nextPrefixHash: sha256(JSON.stringify(nextPrefix)),
          updatedAt: Date.now(),
          created: createdSession,
        }
        writeStore(sessionsPath, store)
      } catch {}
    }

    return { upstream, saveSession, createdSession }
  }

  async function handleChat(reqBody, auth, signal) {
    const modelName = String(reqBody.model || "")
    const stream = booleanOr(reqBody.stream, false)

    let chat
    try {
      chat = await chatFetch(reqBody, auth, signal)
    } catch (e) {
      if (e?.name === "AbortError") throw e
      return askGoErrorToResponse(e)
    }

    const completionId = "chatcmpl-" + crypto.randomBytes(12).toString("hex")
    const created = Math.floor(Date.now() / 1000)

    if (!stream) {
      let answer = ""
      let reasoning = ""
      let usage = null
      let streamError = null
      try {
        await readAskGoStream(chat.upstream, {
          onAnswer: (t) => {
            answer += t
          },
          onThink: (t) => {
            reasoning += t
          },
          onUsage: (u) => {
            usage = u
          },
          onError: (e) => {
            streamError = e
          },
        })
      } catch (e) {
        if (e?.name === "AbortError") throw e
        streamError = e
      }
      if (streamError && !answer) return askGoErrorToResponse(streamError)
      chat.saveSession(answer)
      const message = { role: "assistant", content: answer }
      if (reasoning) message.reasoning_content = reasoning
      const out = {
        id: completionId,
        object: "chat.completion",
        created,
        model: modelName,
        choices: [
          {
            index: 0,
            message,
            finish_reason: "stop",
          },
        ],
      }
      if (usage) out.usage = usage
      return new Response(JSON.stringify(out), {
        status: 200,
        headers: { "content-type": "application/json; charset=utf-8" },
      })
    }

    // Streaming: turn AskGo events into OpenAI chat.completion.chunk SSE.
    const encoder = new TextEncoder()
    let finalUsage = null
    let answerText = ""
    const streamBody = new ReadableStream({
      async start(controller) {
        let closed = false
        const send = (obj) => {
          if (closed) return
          controller.enqueue(encoder.encode(`data: ${JSON.stringify(obj)}\n\n`))
        }
        const chunk = (delta, finish = null, usage = undefined) => {
          const c = {
            id: completionId,
            object: "chat.completion.chunk",
            created,
            model: modelName,
            choices: [
              {
                index: 0,
                delta,
                finish_reason: finish,
              },
            ],
          }
          if (usage) c.usage = usage
          return c
        }
        const stop = () => {
          if (closed) return
          closed = true
          try {
            controller.close()
          } catch {}
        }
        const finish = (extraUsage = null) => {
          if (closed) return
          send(chunk({}, "stop", extraUsage || finalUsage || undefined))
          if (!closed) controller.enqueue(encoder.encode("data: [DONE]\n\n"))
          stop()
        }

        send(chunk({ role: "assistant", content: "" }))

        let streamError = null
        try {
          await readAskGoStream(chat.upstream, {
            onAnswer: (text) => {
              answerText += text
              send(chunk({ content: text }))
            },
            onThink: (text) => {
              send(chunk({ reasoning_content: text }))
            },
            onUsage: (u) => {
              finalUsage = u
            },
            onError: (e) => {
              streamError = e
            },
          })
        } catch (e) {
          if (e?.name !== "AbortError") streamError = e
        }

        if (streamError) {
          if (!closed) {
            send({ error: { message: streamError.message || String(streamError), type: "askgo_error" } })
            if (!closed) controller.enqueue(encoder.encode("data: [DONE]\n\n"))
          }
          stop()
          return
        }
        chat.saveSession(answerText)
        finish()
      },
    })

    return new Response(streamBody, {
      status: 200,
      headers: {
        "content-type": "text/event-stream; charset=utf-8",
        "cache-control": "no-cache",
        connection: "keep-alive",
      },
    })
  }

  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      cfg.provider[PROVIDER] ??= {
        name: "AskGo",
        npm: "@ai-sdk/openai-compatible",
        api: ORIGIN + "/v1",
        models: {
          [MODEL_TEMPLATE_ID]: {
            name: "AskGo",
            limit: { context: DEFAULT_CONTEXT, output: DEFAULT_OUTPUT },
            tool_call: false,
            reasoning: false,
            modalities: { input: ["text"], output: ["text"] },
          },
        },
      }
    },

    auth: {
      provider: PROVIDER,

      methods: [
        {
          type: "api",
          label: "AskGo 账号密码登录",
          prompts: [
            {
              type: "text",
              key: "account",
              message: "AskGo 账号（邮箱或手机号）",
              placeholder: "you@example.com",
              validate: (v) => (String(v || "").trim() ? undefined : "请输入邮箱或手机号"),
            },
            {
              type: "password",
              key: "password",
              message: "AskGo 密码",
              placeholder: "密码",
              validate: (v) => (String(v || "").length >= 5 ? undefined : "密码至少 5 位"),
            },
          ],
          async authorize(inputs) {
            const account = String(inputs?.account || "").trim()
            const password = String(inputs?.password || "")
            if (!account || !password) return { type: "failed", error: "请输入账号和密码" }
            const isEmail = account.includes("@")
            const body = {
              password,
              login_type: 3,
              land: LAND,
              device_type: DEVICE_TYPE,
              [isEmail ? "email" : "phone"]: account,
            }
            try {
              const r = await api("/app/account/login/askgo_login_v2", body)
              return await finishLogin(r?.data, { email: isEmail ? account : undefined, phone: isEmail ? undefined : account })
            } catch (e) {
              return { type: "failed", error: e?.message || "登录失败" }
            }
          },
        },
        // Email code: one sign-in flow. `ask` is magpie's sequential prompt
        // hook: answer email -> the code is sent right there -> answer code ->
        // authorize logs in. The static `prompts` below are only for clients
        // that don't support `ask` (and to tell magpie not to ask for an API
        // key beside our own questions).
        {
          type: "api",
          label: "AskGo 邮箱验证码登录",
          prompts: [
            {
              type: "text",
              key: "email",
              message: "邮箱",
              placeholder: "you@example.com",
              validate: (v) => (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v || "").trim()) ? undefined : "邮箱格式不正确"),
            },
            {
              type: "password",
              key: "email_code",
              message: "邮箱验证码",
              placeholder: "6 位验证码",
              validate: (v) => (String(v || "").trim() ? undefined : "请输入验证码"),
            },
          ],
          async ask(inputs) {
            const email = String(inputs?.email ?? "").trim()
            if (!email) {
              return {
                type: "text",
                key: "email",
                message: "AskGo 账号邮箱",
                placeholder: "you@example.com",
              }
            }
            if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
              throw new Error("邮箱格式不正确")
            }
            const code = String(inputs?.email_code ?? "").trim()
            if (code) return null
            const sentKey = "email:" + email.toLowerCase()
            const last = codeSentAt.get(sentKey) || 0
            if (Date.now() - last > 60_000) {
              try {
                await api("/app/captcha/get/email_code", { email, scene_type: 1 })
              } catch (e) {
                throw new Error(e?.message || "验证码发送失败")
              }
              codeSentAt.set(sentKey, Date.now())
            }
            return {
              type: "password",
              key: "email_code",
              message: `验证码已发送到 ${email}，请输入邮箱验证码`,
              placeholder: "6 位验证码",
            }
          },
          async authorize(inputs) {
            const email = String(inputs?.email || "").trim()
            const code = String(inputs?.email_code || "").trim()
            if (!email || !code) return { type: "failed", error: "请输入邮箱和验证码" }
            try {
              const r = await api("/app/account/login/askgo_login_v2", {
                email,
                email_code: code,
                login_type: 2,
                land: LAND,
                device_type: DEVICE_TYPE,
              })
              return await finishLogin(r?.data, { email })
            } catch (e) {
              return { type: "failed", error: e?.message || "登录失败" }
            }
          },
        },
        // SMS code: same one-flow pattern (phone -> send -> code -> log in).
        {
          type: "api",
          label: "AskGo 短信验证码登录",
          prompts: [
            {
              type: "text",
              key: "phone",
              message: "手机号（中国大陆）",
              placeholder: "13800138000",
              validate: (v) => (/^1[3-9]\d{9}$/.test(String(v || "").trim()) ? undefined : "手机号格式不正确"),
            },
            {
              type: "password",
              key: "sms_code",
              message: "短信验证码",
              placeholder: "6 位验证码",
              validate: (v) => (String(v || "").trim() ? undefined : "请输入验证码"),
            },
          ],
          async ask(inputs) {
            const phone = String(inputs?.phone ?? "").trim()
            if (!phone) {
              return {
                type: "text",
                key: "phone",
                message: "AskGo 账号手机号（中国大陆）",
                placeholder: "13800138000",
              }
            }
            if (!/^1[3-9]\d{9}$/.test(phone)) {
              throw new Error("手机号格式不正确")
            }
            const code = String(inputs?.sms_code ?? "").trim()
            if (code) return null
            const sentKey = "sms:" + phone
            const last = codeSentAt.get(sentKey) || 0
            if (Date.now() - last > 60_000) {
              try {
                await api("/app/captcha/get/sms_code", { call_number: phone, kingdom: "+86", scene_type: 1 })
              } catch (e) {
                throw new Error(e?.message || "验证码发送失败")
              }
              codeSentAt.set(sentKey, Date.now())
            }
            return {
              type: "password",
              key: "sms_code",
              message: `验证码已发送到 +86 ${phone}，请输入短信验证码`,
              placeholder: "6 位验证码",
            }
          },
          async authorize(inputs) {
            const phone = String(inputs?.phone || "").trim()
            const code = String(inputs?.sms_code || "").trim()
            if (!phone || !code) return { type: "failed", error: "请输入手机号和验证码" }
            try {
              const r = await api("/app/account/login/sms_code", {
                account_name: phone,
                kingdom: "+86",
                sms_code: code,
                land: LAND,
                device_type: DEVICE_TYPE,
              })
              return await finishLogin(r?.data, { phone })
            } catch (e) {
              return { type: "failed", error: e?.message || "登录失败" }
            }
          },
        },
        {
          type: "api",
          label: "粘贴 AskGo 登录 Token",
          prompts: [
            {
              type: "password",
              key: "token",
              message: "AskGo 登录 Token（浏览器登录 askgo.co 后，F12 → Application → Session Storage → token）",
              placeholder: "粘贴 token",
              validate: (v) => (String(v || "").trim() ? undefined : "请输入 token"),
            },
          ],
          async authorize(inputs) {
            const token = String(inputs?.token || "").trim()
            if (!token) return { type: "failed", error: "请输入 token" }
            try {
              return await finishLogin({ token, open_id: undefined }, { token })
            } catch (e) {
              return { type: "failed", error: e?.message || "token 无效" }
            }
          },
        },
      ],

      async loader(getAuth) {
        let auth
        try {
          auth = await getAuth()
        } catch {
          return {}
        }
        if (!auth || !auth.key) return {}
        const currentAuth = auth
        return {
          baseURL: ORIGIN + "/v1",
          async fetch(_url, init = {}) {
            let reqBody
            try {
              const rawBody = init?.body
              const textBody = typeof rawBody === "string" ? rawBody : new TextDecoder().decode(rawBody)
              reqBody = JSON.parse(textBody)
            } catch {
              return openaiErrorResponse(400, "请求体不是合法的 JSON", "invalid_request_error")
            }
            try {
              return await handleChat(reqBody, currentAuth, init?.signal)
            } catch (e) {
              if (e?.name === "AbortError") throw e
              return askGoErrorToResponse(e)
            }
          },
        }
      },

      async usage(getAuth) {
        let auth
        try {
          auth = await getAuth()
        } catch {
          return { error: "读取登录信息失败" }
        }
        if (!auth || !auth.key) return { error: "未登录" }
        const meta = auth.metadata || {}
        const murmur = meta.murmur
        if (!murmur) return { error: "登录信息缺少设备标识，请重新登录" }
        try {
          const { day, month, vip, free, total } = await fetchIntegral(auth.key, murmur)
          const windows = [
            {
              name: "积分",
              balance: total,
              balanceText: String(total),
              unit: "积分",
            },
            {
              name: "每日积分",
              balance: day,
              balanceText: String(day),
              aside: true,
              unit: "积分",
            },
            {
              name: "每月积分",
              balance: month,
              balanceText: String(month),
              aside: true,
              unit: "积分",
            },
            {
              name: "会员积分",
              balance: vip,
              balanceText: String(vip),
              aside: true,
              unit: "积分",
            },
            {
              name: "免费积分",
              balance: free,
              balanceText: String(free),
              aside: true,
              unit: "积分",
            },
          ]
          return {
            user: meta.email || meta.phone || meta.nickname || undefined,
            plan: meta.plan || undefined,
            windows,
          }
        } catch (e) {
          if (e instanceof ApiError && isAuthCode(e.code)) {
            return { error: "登录已过期，请重新登录", signIn: "expired" }
          }
          return { error: e?.message || "读取积分失败" }
        }
      },

      // magpie calls this once per Beijing day per signed-in account while
      // the user has auto check-in enabled for this provider. AskGo's daily
      // 50 points are granted automatically by the service (there is no
      // claim button or API on the website), so the daily check-in reads the
      // points endpoint: a positive daily balance means today's grant is in
      // the account, and zero means it has already been used today.
      async checkin(getAuth) {
        let auth
        try {
          auth = await getAuth()
        } catch {
          return { outcome: "failed", message: "读取登录信息失败" }
        }
        if (!auth || !auth.key) return { outcome: "failed", message: "未登录" }
        const meta = auth.metadata || {}
        const murmur = meta.murmur
        if (!murmur) return { outcome: "failed", message: "登录信息缺少设备标识，请重新登录" }
        try {
          const { day, total } = await fetchIntegral(auth.key, murmur)
          if (day > 0) {
            return {
              outcome: "claimed",
              credit: day,
              message: `今日每日积分已到账：可用 ${day}，总积分 ${total}。AskGo 每日 50 积分由系统自动发放，无需手动领取。`,
            }
          }
          return {
            outcome: "done",
            message: `今日每日积分已发放，当前每日积分 0（已用完）；总积分 ${total}。AskGo 每日 50 积分由系统自动发放，无需手动领取。`,
          }
        } catch (e) {
          if (e instanceof ApiError && isAuthCode(e.code)) {
            return { outcome: "failed", message: "登录已过期，请重新登录", signIn: "expired" }
          }
          return { outcome: "failed", message: e?.message || "签到失败" }
        }
      },
    },

    provider: {
      id: PROVIDER,
      async models(provider, options = {}) {
        const auth = options?.auth
        const given = provider?.models || {}
        const base = given[MODEL_TEMPLATE_ID] || Object.values(given).find((m) => m && typeof m === "object")
        const token = auth?.key
        if (!token) return given
        const meta = auth?.metadata || {}
        const murmur = meta.murmur
        if (!murmur) return given
        let groups
        try {
          groups = await fetchModelGroups(token, murmur)
        } catch (e) {
          if (e instanceof ApiError && isAuthCode(e.code)) {
            throw Object.assign(new Error("AskGo 登录已过期，请重新登录"), { signIn: "expired" })
          }
          throw e
        }
        const models = flattenChatModels(groups)
        if (!models.length) return given
        const out = {}
        for (const m of models) {
          const id = String(m.modelType)
          const fallbackApi = { id, npm: "@ai-sdk/openai-compatible", url: ORIGIN + "/v1" }
          const model = base
            ? {
                ...base,
                id,
                name: m.name,
                providerID: PROVIDER,
                // The API id must be the AskGo mode_type, not the template's
                // placeholder id, or requests arrive here as "askgo-chat".
                api: { ...(base.api || {}), ...fallbackApi },
                reasoning: m.thinking,
                tool_call: false,
              }
            : {
                id,
                name: m.name,
                providerID: PROVIDER,
                api: fallbackApi,
                limit: { context: DEFAULT_CONTEXT, output: DEFAULT_OUTPUT },
                capabilities: {
                  reasoning: m.thinking,
                  toolcall: false,
                  attachment: false,
                  input: { text: true, image: false },
                },
                cost: { input: 0, output: 0, cache: { read: 0, write: 0 } },
              }
          model.capabilities = {
            ...(model.capabilities || {}),
            reasoning: m.thinking,
            toolcall: false,
            attachment: false,
            input: { text: true, image: false },
          }
          if (m.credit > 0) model.tag = `消耗 ${m.credit} 积分`
          if (m.thinking) {
            model.variants = model.variants || { low: {}, medium: {}, high: {} }
          } else {
            model.variants = undefined
          }
          out[id] = model
        }
        return out
      },
    },
  }

  // Shared by every sign-in method: take the login response, fetch the profile
  // and build the stored API-key style auth (key = token, metadata = ids).
  async function finishLogin(data, extra = {}) {
    const token = data?.token
    if (!token) return { type: "failed", error: "AskGo 没有返回 token" }
    const murmur = newMurmur()
    let profile = {}
    try {
      profile = await fetchProfile(token, murmur)
    } catch (e) {
      if (e instanceof ApiError && isAuthCode(e.code)) {
        return { type: "failed", error: "token 无效或已过期" }
      }
      // Profile lookup is best-effort; if AskGo is briefly unhappy but login
      // itself succeeded we still keep the token.
      profile = {}
    }
    const openId = String(data?.open_id ?? profile?.open_id ?? extra?.openId ?? "")
    const userId = profile?.id ?? ""
    const finalMurmur = typeof profile?.ua === "string" && profile.ua ? profile.ua : murmur
    const email = extra?.email || profile?.email || undefined
    const phone = extra?.phone || profile?.mobile || profile?.phone || undefined
    const nickname = profile?.nick_name || profile?.nickname || undefined
    const plan = profile?.member_name || undefined
    const accountId = String(email || phone || profile?.email || profile?.mobile || openId || nickname || "askgo")
    const metadata = {
      openId,
      murmur: finalMurmur,
      userId,
      email,
      phone,
      nickname,
      plan,
      accountId,
    }
    return {
      type: "success",
      key: token,
      accountId,
      uid: userId ? String(userId) : undefined,
      email,
      metadata,
    }
  }
}

// Test-only handle: never exported as a function (magpie would call it).
export const _internal = {
  PROVIDER,
  ORIGIN,
  PUBLIC_KEY,
  ApiError,
  rsaEncrypt,
  sha256,
  isAuthCode,
  promptText,
  parseUsage,
  parseModelType,
  flattenChatModels,
  flattenConversation,
  truncateTitle,
  conversationAnchor,
  reasoningLevel,
  readAskGoStream,
  contentToText,
  openaiErrorResponse,
  askGoErrorToResponse,
  storeFile,
  readStore,
  writeStore,
}