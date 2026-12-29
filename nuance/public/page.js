// Browser page: login, then SDK conversation. The token function asks
// our server (which holds the API key) for a fresh st_ token per Start.
import { createNuanceConversation } from "@nuancelabs/js-sdk";

const $ = (id) => document.querySelector(id);
const status = $("#status");
const transcript = $("#transcript");

async function postJson(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "fetch" },
    body: JSON.stringify(body ?? {}),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error ?? `request failed (${response.status})`);
  return data;
}

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await postJson("/api/login", { username: $("#username").value, password: $("#password").value });
    $("#login-form").hidden = true;
    $("#call").hidden = false;
  } catch (error) {
    alert(`Sign-in failed: ${error.message}`);
  }
});

$("#logout").addEventListener("click", async () => {
  await postJson("/api/logout").catch(() => undefined);
  location.reload();
});

const conversation = createNuanceConversation({
  mediaDevices: { cameraEnabled: false },
  token: async () => {
    const { token } = await postJson("/api/nuance-token");
    return token;
  },
});

conversation.onChange((event) => {
  if (event.type === "avatar-preparing") {
    status.textContent = "Getting the persona ready (up to half a minute)…";
  }
  if (event.type === "tracks-changed") {
    conversation.avatar.videoTrack?.attach($("#avatar-video"));
    conversation.avatar.audioTrack?.attach($("#avatar-audio"));
  }
  if (event.type === "avatar-presented") {
    status.textContent = "Connected. Say hello!";
    void conversation.sendInterfaceEvent({
      type: "response.create",
      response: { instructions: "Greet the user and ask how you can help." },
    });
  }
  if (event.type === "session-ended") {
    status.textContent = `Conversation over (${event.reason}). ${event.message ?? ""}`;
  }
});

conversation.onInterfaceEvent((event) => {
  if (event.type === "session.output_transcript.delta") {
    transcript.textContent += String(event.delta);
  }
  if (event.type === "session.output_audio.done") {
    transcript.textContent += "\n";
  }
});

$("#start").addEventListener("click", () => {
  status.textContent = "Connecting…";
  conversation.connect().catch((error) => {
    status.textContent =
      error.message === "sign_in_required"
        ? "Sign in first, then press Start."
        : `Couldn't start: ${error.message}`;
  });
});

$("#hang-up").addEventListener("click", () => {
  void conversation.disconnect();
});
