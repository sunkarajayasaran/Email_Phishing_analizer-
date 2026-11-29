/* Email Analyser - Client-Side JavaScript */
document.addEventListener('DOMContentLoaded', function() {
    const analyzeBtn = document.getElementById('analyzeBtn');
    const resultsSection = document.getElementById('resultsSection');
    const rawEmailTextarea = document.getElementById('rawEmail');
    const emlFile = document.getElementById('emlFile');
    const verdictBadge = document.getElementById('verdictBadge');
    const riskScore = document.getElementById('riskScore');
    const confidenceBadge = document.getElementById('confidenceBadge');
    const scoreFill = document.querySelector('.score-fill');
    
    // Map verdict to badge class
    const verdictClasses = {
        'Safe': 'badge badge-safe',
        'Suspicious': 'badge badge-suspicious',
        'Likely Phishing': 'badge badge-phishing'
    };
    
    // Map confidence to badge class
    const confidenceClasses = {
        'Low': 'confidence-badge confidence-low',
        'Medium': 'confidence-badge confidence-medium',
        'High': 'confidence-badge confidence-high'
    };
    
    // Update UI with analysis results
    function updateUI(result) {
        // Update verdict badge
        const verdictClass = verdictClasses[result.verdict] || 'badge badge-safe';
        verdictBadge.className = verdictClass;
        verdictBadge.textContent = result.verdict;
        
        // Update risk score
        riskScore.textContent = result.risk_score;
        const scorePercent = (result.risk_score / 100) * 100;
        scoreFill.style.width = scorePercent + '%';
        scoreFill.style.backgroundColor = 
            result.verdict === 'Safe' ? var(--success-color') :
            result.verdict === 'Suspicious' ? var(--warning-color) : var(--danger-color);
        
        // Update confidence badge
        const confClass = confidenceClasses[result.confidence] || 'confidence-badge confidence-low';
        confidenceBadge.className = confClass;
        confidenceBadge.textContent = result.confidence;
        
        // Show results section
        resultsSection.style.display = 'block';
    }
    
    // Handle analyze button click
    analyzeBtn.addEventListener('click', function() {
        const rawEmail = rawEmailTextarea.value.trim();
        const emlFile = emlFile.files[0];
        
        if (!rawEmail && !emlFile) {
            alert('Please paste email source or upload a .eml file.');
            return;
        }
        
        const formData = new FormData();
        if (rawEmail) {
            formData.append('raw_email', rawEmail);
        }
        if (emlFile) {
            formData.append('eml_file', emlFile);
        }
        
        // Show loading state
        analyzeBtn.disabled = true;
        analyzeBtn.textContent = 'Analyzing...';
        
        fetch('/analyze', {
            method: 'POST',
            body: formData
        })
        .then(response => response.json())
        .then(data => {
            if (data.error) {
                alert(data.error);
                return;
            }
            updateUI(data);
        })
        .catch(error => {
            console.error('Error:', error);
            alert('An error occurred during analysis.');
        })
        .finally(() => {
            analyzeBtn.disabled = false;
            analyzeBtn.textContent = 'Analyze Email';
        });
    });
    
    // Handle file selection
    emlFile.addEventListener('change', function() {
        if (this.files[0]) {
            const reader = new FileReader();
            reader.onload = function(e) {
                rawEmailTextarea.value = e.target.result;
            };
            reader.readAsText(this.files[0]);
        }
    });
});