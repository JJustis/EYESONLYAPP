from PIL import Image
import numpy as np

class ImageSafety:
    """
    Implements pixel-level safety injections to prevent code execution
    from hidden payloads in images.
    """

    @staticmethod
    def inject_safety_measures(image: Image.Image) -> Image.Image:
        """
        Apply LSB corruption on strategic pixels to break potential code injections.
        This follows the spec's requirement to alter pixels at regular intervals.

        Args:
            image: PIL Image object

        Returns:
            PIL Image with safety measures applied
        """
        # Convert to numpy array for manipulation
        img_array = np.array(image)

        height, width = img_array.shape[:2]

        # Apply LSB corruption on strategic pixels (every 8th pixel)
        for y in range(0, height, 8):
            for x in range(0, width, 8):
                if len(img_array.shape) == 3:  # RGB image
                    # Flip LSB on each channel
                    img_array[y, x] ^= 0x01
                else:  # Grayscale
                    img_array[y, x] ^= 0x01

        # Convert back to PIL Image
        return Image.fromarray(img_array)

    @staticmethod
    def apply_additional_safety(image: Image.Image) -> Image.Image:
        """
        Additional safety measure: randomize metadata and ensure no executable headers.
        """
        # Remove all EXIF data which could contain exploits
        data = list(image.getdata())
        image_without_exif = Image.new(image.mode, image.size)
        image_without_exif.putdata(data)

        return image_without_exif
