document.addEventListener('DOMContentLoaded', () => {

    // 1. HANDLE LOGIN FORM (Runs only if we are on the login page)
    const loginForm = document.getElementById('loginForm');
    if (loginForm) {
        loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            const email = document.getElementById('email').value;
            const password = document.getElementById('password').value;
            const messageEl = document.getElementById('message');

            try {
                const response = await fetch('/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });

                const data = await response.json();

                if (response.ok) {
                    // SUCCESS: Redirect to your student management page
                    window.location.href = 'students.html'; 
                } else {
                    if (messageEl) messageEl.textContent = data.message || 'Login failed';
                }
            } catch (err) {
                console.error('Login error:', err);
            }
        });
    }

    // 2. HANDLE STUDENT FORM (Runs only if we are on the student management page)
    const studentForm = document.getElementById('studentForm');
    if (studentForm) {
        // Fetch existing students immediately when page loads
        fetchStudents();

        studentForm.addEventListener('submit', async (e) => {
            e.preventDefault();

            const studentData = {
                first_name: document.getElementById('first_name').value,
                last_name: document.getElementById('last_name').value,
                email: document.getElementById('email').value,
                gender: document.getElementById('gender').value,
                date_of_birth: document.getElementById('date_of_birth').value
            };

            try {
                const response = await fetch('/students', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(studentData)
                });

                if (response.ok) {
                    studentForm.reset();
                    fetchStudents(); // Refresh the list
                } else {
                    alert('Failed to add student');
                }
            } catch (err) {
                console.error('Error:', err);
            }
        });
    }
});

// Helper function to fetch and render students from GET /students
async function fetchStudents() {
    try {
        const response = await fetch('/students');
        const data = await response.json();
        
        const listElement = document.getElementById('studentList');
        if (!listElement) return; // Exit if list element isn't on this page

        listElement.innerHTML = '';

        data.results.forEach(student => {
            const li = document.createElement('li');
            li.textContent = `${student.first_name} ${student.last_name} — ${student.email} (${student.gender})`;
            listElement.appendChild(li);
        });
    } catch (err) {
        console.error('Failed to load students:', err);
    }
}