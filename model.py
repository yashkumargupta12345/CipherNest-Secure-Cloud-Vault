import joblib
import os
from feature_extraction import extract_features

model = joblib.load('ML_model/malwareclassifier-V2.pkl')

def load_model(model_path='ML_model/malwareclassifier-V2.pkl'):
    """Load the trained malware classification model."""
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model file not found: {model_path}")
    return joblib.load(model_path)

def allowed_file(filename, allowed_extensions={'dll', 'exe','bin'}):
    """Check if the file has an allowed extension."""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in allowed_extensions

def predict_malware(file_path):
    """Analyze a file using the trained model."""
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")
    
    if not allowed_file(file_path):
        return "Legitmate"
    
    # Extract features and make prediction
    features = extract_features(file_path)  # Your feature extraction function
    prediction = model.predict(features)  # Predict using the model
    
    result = "Malware" if prediction[0]== 1 else "Legitmate"
    return result




