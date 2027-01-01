<script setup>
import { onMounted, ref } from 'vue';
const notes = ref([]), title = ref(''), body = ref(''), error = ref('');
async function load() { const r = await fetch('/api/notes'); if (!r.ok) { error.value = 'Chargement impossible'; return; } notes.value = await r.json(); }
async function add() {
  error.value = '';
  const r = await fetch('/api/notes', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ title: title.value, body: body.value }) });
  if (!r.ok) { error.value = (await r.json()).message; return; }
  title.value = body.value = ''; await load();
}
onMounted(load);
</script>
<template>
  <h1>Atelier de notes</h1>
  <form @submit.prevent="add">
    <label>Titre <input v-model="title"></label>
    <label>Texte <textarea v-model="body"></textarea></label>
    <button>Ajouter</button>
  </form>
  <p v-if="error" role="alert">{{ error }}</p>
  <article v-for="n in notes" :key="n.id"><h2>{{ n.title }}</h2><div v-html="n.html"></div></article>
</template>
