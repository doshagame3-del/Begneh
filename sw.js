self.addEventListener("push", (event) => {
  let data = { title: "بجنيه", body: "لديك إشعار جديد" };
  try {
    if (event.data) data = event.data.json();
  } catch (_) {}
  event.waitUntil(
    self.registration.showNotification(data.title || "بجنيه", {
      body: data.body || "",
      dir: "rtl",
      lang: "ar",
      data: { url: "/#notes" },
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const url = (event.notification.data && event.notification.data.url) || "/";
  event.waitUntil(clients.openWindow(url));
});
