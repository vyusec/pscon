const users = fetch('/api/v1/users', { method: 'GET', headers: { Authorization: `Bearer ${token}` } });
const admin = fetch(`/api/v1/admin/users/${id}`, { method: 'DELETE' });
const remote = axios.get('https://api.example.com/v1/items');
const socket = new WebSocket('wss://api.example.com/socket');
const query = gql`query GetUsers { users { id email } }`;
const chunk = import('/assets/chunk-abc123.js');
const config = { apiUrl: '/api/v2/config', graphql: '/graphql' };
// sourceMappingURL=app.js.map
// --- hunter fixtures (fake values, shaped like real ones) ---
const firebaseConfig = { apiKey: '__FAKE_GOOGLE__', projectId: 'demo-123', databaseURL: 'https://demo-123.firebaseio.com' };
const stripeKey = '__FAKE_STRIPE__';
const contactEmail = 'jane.doe@fixture-corp.example';
const supportPhone = '+1 (415) 555-0132';
const testCard = '4111 1111 1111 1111';
const internalHost = 'http://10.0.4.21:8080/admin';
