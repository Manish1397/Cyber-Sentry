from flask import Flask, render_template, request, jsonify
import joblib
from feature_extraction import FeatureExtractor
import os
import numpy as np

app = Flask(__name__)

# Global variables
MODEL_PATH = 'models/phishing_model.pkl'
SCALER_PATH = 'models/scaler.pkl'
FEATURE_NAMES_PATH = 'models/feature_names.pkl'

model = None
scaler = None
feature_names = None
extractor = FeatureExtractor()

def load_model():
    """Load the trained model, scaler, and feature names"""
    global model, scaler, feature_names
    
    try:
        if os.path.exists(MODEL_PATH):
            model = joblib.load(MODEL_PATH)
            print("✅ Model loaded successfully!")
        else:
            print("❌ Model not found! Please train the model first.")
            return False
        
        if os.path.exists(SCALER_PATH):
            scaler = joblib.load(SCALER_PATH)
            print("✅ Scaler loaded successfully!")
        else:
            print("⚠️  Scaler not found! Predictions may be less accurate.")
            scaler = None
        
        if os.path.exists(FEATURE_NAMES_PATH):
            feature_names = joblib.load(FEATURE_NAMES_PATH)
            print("✅ Feature names loaded successfully!")
        else:
            print("⚠️  Feature names not found!")
            feature_names = None
        
        return True
    
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return False

def apply_rule_based_override(url, features, ml_prediction, ml_confidence):
    """Apply rule-based logic to override ML prediction if confidence is low"""
    
    # If ML is very confident, trust it
    if ml_confidence > 85:
        return ml_prediction, ml_confidence, []
    
    override_reasons = []
    final_prediction = ml_prediction
    
    # Rule 1: Known legitimate domain
    if features.get('is_known_domain', 0) == 1:
        if ml_prediction == 1 and ml_confidence < 70:
            final_prediction = 0  # Override to legitimate
            override_reasons.append("✅ Recognized as trusted domain")
    
    # Rule 2: Strong phishing indicators
    strong_phishing_score = 0
    if features.get('has_ip', 0) == 1:
        strong_phishing_score += 3
    if features.get('suspicious_tld', 0) == 1:
        strong_phishing_score += 2
    if features.get('at_count', 0) > 0:
        strong_phishing_score += 2
    if features.get('phishing_keyword_count', 0) >= 2:
        strong_phishing_score += 2
    if features.get('brand_misspelling', 0) == 1:
        strong_phishing_score += 2
    
    if strong_phishing_score >= 5:
        if ml_prediction == 0:
            final_prediction = 1  # Override to phishing
            override_reasons.append("⚠️ Multiple strong phishing indicators detected")
    
    # Rule 3: HTTPS + Known TLD + No suspicious keywords = Likely safe
    if (features.get('has_https', 0) == 1 and 
        features.get('suspicious_tld', 0) == 0 and 
        features.get('phishing_keyword_count', 0) == 0 and
        features.get('has_ip', 0) == 0):
        if ml_prediction == 1 and ml_confidence < 65:
            final_prediction = 0
            override_reasons.append("✅ Secure connection with normal domain characteristics")
    
    return final_prediction, ml_confidence, override_reasons

def get_warning_signs(features, prediction):
    """Identify warning signs in the URL"""
    warnings = []
    
    if prediction == 1:  # Only show warnings for phishing URLs
        if features.get('has_https', 1) == 0:
            warnings.append('⚠️ No HTTPS encryption')
        
        if features.get('has_ip', 0) == 1:
            warnings.append('⚠️ URL contains IP address')
        
        if features.get('suspicious_tld', 0) == 1:
            warnings.append('⚠️ Suspicious domain extension (.tk, .ml, etc.)')
        
        if features.get('phishing_keyword_count', 0) > 0:
            warnings.append('⚠️ Contains suspicious keywords (verify, login, etc.)')
        
        if features.get('is_shortened', 0) == 1:
            warnings.append('⚠️ URL shortening service detected')
        
        if features.get('at_count', 0) > 0:
            warnings.append('⚠️ Contains @ symbol (possible redirect)')
        
        if features.get('subdomain_count', 0) > 2:
            warnings.append('⚠️ Excessive subdomains')
        
        if features.get('url_length', 0) > 75:
            warnings.append('⚠️ Unusually long URL')
        
        if features.get('brand_misspelling', 0) == 1:
            warnings.append('⚠️ Possible brand name misspelling')
    
    return warnings

# Load model on startup
load_model()

@app.route('/')
def home():
    """Render the home page"""
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    """Predict if a URL is phishing or legitimate"""
    try:
        # Check if model is loaded
        if model is None:
            return jsonify({
                'error': 'Model not loaded. Please train the model first by running: python train_model.py'
            }), 500
        
        # Get URL from request
        data = request.get_json()
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'No URL provided'}), 400
        
        # Validate URL format
        if not url.startswith('http://') and not url.startswith('https://'):
            url = 'http://' + url
        
        # Extract features
        features = extractor.extract_features(url)
        feature_values = np.array([list(features.values())])
        
        # Scale features if scaler is available
        if scaler is not None:
            feature_values_scaled = scaler.transform(feature_values)
        else:
            feature_values_scaled = feature_values
        
        # Make prediction
        prediction = model.predict(feature_values_scaled)[0]
        probability = model.predict_proba(feature_values_scaled)[0]
        
        # Calculate confidence
        confidence = float(max(probability) * 100)
        
        # Apply rule-based override for low-confidence predictions
        final_prediction, final_confidence, override_reasons = apply_rule_based_override(
            url, features, prediction, confidence
        )
        
        # Determine risk level
        if final_prediction == 0:  # Legitimate
            risk_level = 'Low'
            risk_color = 'green'
        else:  # Phishing
            if final_confidence > 80:
                risk_level = 'High'
                risk_color = 'red'
            elif final_confidence > 60:
                risk_level = 'Medium'
                risk_color = 'orange'
            else:
                risk_level = 'Low-Medium'
                risk_color = 'yellow'
        
        # Prepare response
        result = {
            'url': url,
            'prediction': 'Phishing' if final_prediction == 1 else 'Legitimate',
            'confidence': round(final_confidence, 2),
            'is_safe': bool(final_prediction == 0),
            'risk_level': risk_level,
            'risk_color': risk_color,
            'probability': {
                'legitimate': round(float(probability[0]) * 100, 2),
                'phishing': round(float(probability[1]) * 100, 2)
            },
            'features': features,
            'warning_signs': get_warning_signs(features, final_prediction),
            'override_applied': len(override_reasons) > 0,
            'override_reasons': override_reasons
        }
        
        return jsonify(result)
    
    except Exception as e:
        print(f"Error in prediction: {e}")
        return jsonify({'error': f'Prediction failed: {str(e)}'}), 500

@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({
        'status': 'running',
        'model_loaded': model is not None,
        'scaler_loaded': scaler is not None,
        'feature_count': len(feature_names) if feature_names else 0
    })

@app.route('/stats')
def stats():
    """Return model statistics"""
    if model is None:
        return jsonify({'error': 'Model not loaded'}), 500
    
    return jsonify({
        'model_type': type(model).__name__,
        'feature_count': len(feature_names) if feature_names else 0,
        'features': feature_names if feature_names else []
    })

if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 Starting CyberSentry Flask Server")
    print("="*60)
    print(f"📡 Server: http://127.0.0.1:5000")
    print(f"💻 Press CTRL+C to quit")
    print("="*60 + "\n")
    
    app.run(debug=True, port=5000, host='0.0.0.0')