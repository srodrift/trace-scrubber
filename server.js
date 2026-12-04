const { createApp } = require('./src/app');
const port = process.env.PORT || 3000;
createApp().listen(port, () => console.log(`Trace Scrubber running at http://localhost:${port}`));
